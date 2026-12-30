# Carbuncle DNS — 運用ガイド (デプロイ / systemd / トラブルシュート)

Phase 2 spec §6.5 / §6.6 / design doc §9.3.8 / §9.4.2 — resolver をホストに
デプロイし、systemd 配下で動かすための手順。

関連ドキュメント:
- telemetry SQLite の読み方 → [`telemetry-schema.md`](telemetry-schema.md)
- control plane (socket / token / JSON-RPC) → [`control-plane.md`](control-plane.md)
- RactorEngine の sizing / 内部構成 → [`ractor-engine.md`](ractor-engine.md)

> **状態の注記:** systemd unit ファイル (`deploy/systemd/carbuncle-resolver.service`
> / `.sysusers`) はリポジトリに同梱済み。`systemd-analyze verify` は
> ディレクティブ妥当性 OK (dev 環境ではバイナリ未インストールの警告のみ)。実機での
> 7 日連続稼働検証と P2-S2 サンドボックス syscall 検証は Phase 2 残作業。

---

## 1. 動作環境

- **公式サポート**: Linux のみ (Ubuntu LTS / Debian stable で確認)。macOS は開発時の
  best-effort のみ ([`ractor-engine.md`](ractor-engine.md) §1)。
- **Ruby**: 4.0.4 以上 (+PRISM 推奨)。`.ruby-version` は 4.0.10、本番は 4.0.9。
- **ネイティブ依存**: `libsqlite3` (telemetry SQLite 用)、`libyaml`。

---

## 2. Docker / compose で動かす (開発・お試し)

リポジトリ同梱の [`Dockerfile`](../Dockerfile) (multi-stage、非 root UID 1000) と
[`compose.yml`](../compose.yml) で起動できる:

```sh
docker compose up resolver
dig @127.0.0.1 -p 5353 example.com.
```

- 設定は [`compose/resolver-config.yaml`](../compose/resolver-config.yaml) を
  `/etc/carbuncle/resolver.yaml` に read-only マウントしている (dev 専用最小設定)。
- データは named volume `resolver-data` (`/var/lib/carbuncle`)、control socket /
  token は `resolver-run` (`/run/carbuncle`)。
- **この dev config を本番にそのまま使わないこと。** 本番は §3 / §4 の systemd +
  `/etc/carbuncle/resolver.yaml` を使う。

---

## 3. systemd でのインストール (本番)

### 3.1 ユーザとディレクトリ

専用システムユーザ `carbuncle` を作る。`systemd-sysusers` 形式
(`deploy/systemd/carbuncle-resolver.sysusers`):

```
u carbuncle - "Carbuncle DNS" /var/lib/carbuncle /usr/sbin/nologin
```

適用 (drop-in ディレクトリは存在しないことがあるので `install -D` で親ごと作る):

```sh
sudo install -Dm644 deploy/systemd/carbuncle-resolver.sysusers /etc/sysusers.d/carbuncle-resolver.conf
sudo systemd-sysusers
```

`/etc/sysusers.d/` は `sysusers.d(5)` が読む正規の drop-in 先だが、ディストリ既定では
未作成のことがある (`/usr/lib/...` 側だけ存在する)。`install -D` (または事前の
`mkdir -p`) で作ってから配置する。

> **sysusers を使わない手も可**: 手動 deploy なら drop-in を使わず直接
> `sudo useradd -r -d /var/lib/carbuncle -s /usr/sbin/nologin carbuncle` でユーザを作っても
> よい。

ディレクトリは service unit の `StateDirectory=carbuncle` / `RuntimeDirectory=carbuncle`
で systemd が起動時に作る: `/var/lib/carbuncle` (0750) と `/run/carbuncle` (0750)。
どちらも `carbuncle:carbuncle` で、control socket (0660) と token (0640) はその中に
置かれる。制御面を使う管理者は `carbuncle` group に入るか root で叩く
([`control-plane.md`](control-plane.md) §1)。

> **tmpfiles は不要**: 以前は `deploy/systemd/carbuncle-resolver.tmpfiles` で
> `/run/carbuncle` の group を `carbuncle-web` にしていたが、`RuntimeDirectory=` が起動の
> たびに group を `carbuncle` に戻すので効いていなかった (design doc ADR-010)。
> 配置済みの `/etc/tmpfiles.d/carbuncle-resolver.conf` は消してよい:
> `sudo rm /etc/tmpfiles.d/carbuncle-resolver.conf`。

### 3.2 バイナリと設定

- 実行ファイル: `carbuncle-resolver` を `/usr/local/bin/` に置く (gem install 時の
  `exe/carbuncle-resolver`)。
- 設定: `/etc/carbuncle/resolver.yaml` を用意 (§4)。
- root hints: `/etc/carbuncle/named.root` に IANA の named.root を置く。unit の `ExecStart` が
  `--root-hints` でこれを読む。
  ```sh
  sudo curl -o /etc/carbuncle/named.root https://www.internic.net/domain/named.root
  ```
  Debian / Ubuntu の `dns-root-data` パッケージにある `/usr/share/dns/root.hints` も同じ形式で、
  こちらを `--root-hints` に渡してもよい。指定したファイルが無いと起動しない (`root hints file not found`)。
  **`--root-hints` を渡さないと、起動はするが警告も出さず、転送しない名前すべてに SERVFAIL を返す。**
  ファイルは起動時に一度だけ読み、root への問い合わせにはそのアドレスを使う (priming はしない)。
  root サーバのアドレスはめったに変わらず、13 系統あるので 1 つが古くなっても引けるが、IANA が
  更新したら差し替えて `systemctl restart` する。

### 3.3 service unit

`deploy/systemd/carbuncle-resolver.service`:

```ini
[Unit]
Description=Carbuncle DNS resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=carbuncle
Group=carbuncle
# --root-hints is required for iterative resolution (§3.2).
ExecStart=/usr/local/bin/carbuncle-resolver --config /etc/carbuncle/resolver.yaml --root-hints /etc/carbuncle/named.root
# SIGHUP re-reads dnssec.trust_anchor (FiberEngine, ADR-066).
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s

# fd budget: one per live inbound connection (dot_max_connections 512 +
# tcp_max_connections 256 + doh_max_connections 256 per listener) + upstream
# sockets + SQLite. The systemd default (soft 1024) is already below that;
# see §3.3.1.
LimitNOFILE=8192

# Capability drop: bind 53 needs CAP_NET_BIND_SERVICE, nothing else.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# Sandbox
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

ReadWritePaths=/var/lib/carbuncle /run/carbuncle
RuntimeDirectory=carbuncle
RuntimeDirectoryMode=0750
StateDirectory=carbuncle
StateDirectoryMode=0750

[Install]
WantedBy=multi-user.target
```

ポイント:
- **port 53 を bind するなら** `ExecStart` の listen を 53 にし、`CAP_NET_BIND_SERVICE`
  でそれだけを許可 (root では動かさない)。dev では 5353 を使うので capability 不要。
- **DoT リスナ (853、Phase 5 / RFC 7858)** を有効にする場合も 853 は特権ポートなので
  同じく `CAP_NET_BIND_SERVICE` で足りる (`AmbientCapabilities` に追加は不要、既に許可済)。
  cert/key は `carbuncle` ユーザが読める必要がある — 例:
  `install -o carbuncle -g carbuncle -m 600 dot.key /etc/carbuncle/dot.key` と
  `... -m644 dot.crt /etc/carbuncle/dot.crt`。`ReadOnlyPaths=/etc/carbuncle` 配下で可。
  証明書は起動時に一度だけ読むので、更新したら `systemctl restart carbuncle-resolver`。
  設定例は `docs/dot.md` / `docs/resolver.example.yaml`。
- **`ExecReload`** は SIGHUP を送り、FiberEngine に `dnssec.trust_anchor` だけを読み直させる
  (ADR-066)。`dns-root-data` を apt で更新したら `systemctl reload carbuncle-resolver`。
  RactorEngine は再読込できないので warn を出すだけ (再起動が要る)。
- `SystemCallFilter=@system-service` で syscall を絞る。bind / sqlite3 が EPERM で
  落ちないことは P2-S2 spike (`spikes/phase2/p2_s2.md`、Phase 2 残作業) で auditctl 検証
  して `SystemCallFilter` を補完する想定。サンドボックスを足して落ちたら、まず
  `journalctl` の `EPERM` / `seccomp` を疑い、`systemd-analyze syscall-filter` で
  確認する。
- `ReadWritePaths` は SQLite と ADoT の状態ファイル (`/var/lib/carbuncle`) と control socket (`/run/carbuncle`)
  の 2 つだけ。`ProtectSystem=strict` で他は read-only。

#### 3.3.1 fd 上限 (`LimitNOFILE`)

Phase 5 以降、inbound の TCP / DoT 接続は**クエリ 1 件で閉じずに保持される**
(ADR-049)。つまり同時接続数ぶんの fd を常時掴む。内訳:

| 用途 | 概算 |
|------|------|
| DoT 接続 | listener あたり最大 `dot_max_connections` (既定 512) |
| 平文 TCP 接続 | listener あたり最大 `tcp_max_connections` (既定 256) |
| DoH 接続 | listener あたり最大 `doh_max_connections` (既定 256) |
| 上流 ADoT 接続 | 最大 `adot_max_sessions` (既定 256、`upstream.adot` 有効時のみ。`docs/adot.md`) |
| 上流ソケット | 反復解決の並行フェッチ + DoT プール |
| listen ソケット / control socket | 数個 |
| SQLite | db + wal + shm の 3 個 |

systemd の既定 (`DefaultLimitNOFILE`、多くのディストロで soft 1024) では既定値の
合計 1024 (DoT 512 + 平文 TCP 256 + DoH 256)、ADoT を有効にすればさらに 256 に対して余裕が無い。**fd が尽きると `accept` が `EMFILE` で失敗し、
`*_max_connections` に達する前に頭打ちになる** — 上限が上限として機能しなくなる。
そのため unit で `LimitNOFILE=8192` を明示している。

`limits` で接続上限を引き上げるときは、この値も併せて見直すこと。実際の値は
`systemctl show carbuncle-resolver -p LimitNOFILE` で確認できる。

> **既存デプロイへの反映**: unit ファイルの変更は `systemctl restart` だけでは効かない。
> `sudo cp deploy/systemd/carbuncle-resolver.service /etc/systemd/system/` →
> `sudo systemctl daemon-reload` → `sudo systemctl restart carbuncle-resolver` の順で
> 適用し、`systemctl show ... -p LimitNOFILE` が `8192` になったことを確認する。

### 3.4 起動

```sh
sudo cp deploy/systemd/carbuncle-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now carbuncle-resolver
systemctl status carbuncle-resolver
```

unit の妥当性チェック (任意):

```sh
systemd-analyze verify deploy/systemd/carbuncle-resolver.service
```

---

## 4. 設定ファイル (`/etc/carbuncle/resolver.yaml`)

主なキーと既定値。完全な構造は [`compose/resolver-config.yaml`](../compose/resolver-config.yaml)
(dev 例) と `lib/carbuncle/resolver/shared/config.rb` を参照。

```yaml
engine: fiber            # 既定。ractor は明示したときだけ (Supervisor 未起動、ADR-073)

listen:
  udp: ["0.0.0.0:53"]    # default は 127.0.0.1:5353 (udp+tcp)。下の注意を参照
  tcp: ["0.0.0.0:53"]

cache:
  max_entries: 100000     # default 100_000
  worker_local_size: 1000 # default 1000

policy:
  block_mode: nxdomain    # nxdomain | null | refused
  refresh_interval: 86400
  # blocklists:                                          # type: hosts | adblock | plain
  #   - {type: hosts, path: /etc/carbuncle/blocklist-hosts.txt}
  #   - /etc/carbuncle/blocklist-plain.txt               # bare string = plain
  # allowlist_file: /etc/carbuncle/allowlist.txt

logging:
  level: info             # debug | info | warn | error
  query_log: blocked_only # blocked_only | full

telemetry:
  db_path: /var/lib/carbuncle/stats.db   # 未設定だと SQLite 無効 (in-memory のみ)
  retention_days: 30

control:
  ipc_socket: /run/carbuncle/control.sock
  token_file: /run/carbuncle/control.token
```

> **オープンリゾルバにしないこと。** carbuncle には送信元によるアクセス制御 (ACL) が
> 無く、届いたクエリにはすべて答える。`0.0.0.0:53` (や `[::]:53`) で listen するのは、
> インターネットから届かないネットワークに限る。外から届くインタフェースで開くと
> オープンリゾルバになり、送信元を偽装した反射・増幅攻撃の踏み台に使われる。グローバル
> アドレスを持つホストでは、LAN 側のアドレスを明示して listen するか、ファイアウォールで
> 53 番 (UDP / TCP、DoT なら 853、DoH なら設定したポート) を LAN からに絞る。

- CLI フラグ (`--listen` / `--log-level` / `--block-mode` / `--write-token` 等) は
  YAML より優先される。全フラグは `carbuncle-resolver --help`。
- `policy.blocklists` は YAML から読み込まれる。各要素は `{type: ..., path: ...}`
  (`type` は `hosts` / `adblock` / `plain`)、または plain リストへのパス文字列。
  不正な `type` や存在しない `path` は起動時に検証エラーで fail-fast する。`--blocklist`
  フラグを併用した場合は YAML 側を完全に置き換える (上書き)。
- hosts / plain / allowlist の `*.example.com` は `example.com` とその配下すべてに一致する
  (adblock の `||example.com^` と同じ)。Unicode 表記の IDN や不正な行は読み飛ばされ、
  起動時と再読込のたびに `policy.lines_skipped` (warn) が件数を出す。IDN は Punycode
  (`xn--...`) で書く。
- ブロックリスト / allowlist は 1 ファイル 64 MiB まで (`limits.policy_max_file_bytes`)。
  超えると起動しない。再読込 (`refresh_interval` または `reload_policy`) では前の
  ポリシーのまま `policy.reload_failed` を warn する。
- **ブロックリストを更新するときは、同じディレクトリの一時ファイルに書いてから
  `mv` (rename) で置き換える。** 直接上書きすると、再読込が書き込み途中のファイルを
  読み、リストの後半が欠けたポリシーになることがある。rename は原子的なので、再読込は
  古いファイルか新しいファイルの全体を読む:

  ```sh
  curl -fsSL https://example.org/hosts -o /etc/carbuncle/blocklist-hosts.txt.tmp \
    && mv /etc/carbuncle/blocklist-hosts.txt.tmp /etc/carbuncle/blocklist-hosts.txt
  ```
- `--write-token PATH` は起動時生成トークンの書き出し先を上書きする
  (`control.token_file` の override、[`control-plane.md`](control-plane.md) §2)。
  `control.token_file` も `--write-token` も無ければ、制御面は認証しない (socket の
  パーミッションだけで守る)。
- `telemetry.db_path` を設定しない限り SQLite ファイルは作られない
  ([`telemetry-schema.md`](telemetry-schema.md) §1)。
- `control.token_file` を設定すると、起動時にそこへ 64 文字 hex トークンが mode 0640 で
  書き出され、制御面は認証を求める ([`control-plane.md`](control-plane.md) §2)。

---

## 5. ログの確認

resolver は **1 行 1 JSON** で標準出力に吐く (`shared/json_logger.rb`)。systemd
配下なら journald に乗る:

```sh
# 直近のログを追う
journalctl -u carbuncle-resolver -f

# event 名で絞る (JSON payload を jq で整形)
journalctl -u carbuncle-resolver -o cat | jq 'select(.event == "query.blocked")'
```

JSON 行の形:

```json
{"ts":"2026-06-01T12:34:56.789Z","level":"info","component":"...","event":"query.blocked","payload":{...}}
```

- `logging.level: info` (既定) では `query.resolved` / `query.blocked` /
  `query.rate_limited` (info) は出るが、`query.received` / `cache.*` /
  `fetch_limiter.*` / `iterator.upstream_query` (debug) は出ない。詳細な経路調査時のみ
  `debug` に上げる。
- 集計・履歴は JSON ログではなく telemetry SQLite を見る
  ([`telemetry-schema.md`](telemetry-schema.md))。

---

## 6. 動作確認

```sh
# 名前解決
dig @127.0.0.1 -p 53 example.com.

# control plane 経由で生存確認 (token は control-plane.md 参照)
TOKEN=$(sudo cat /run/carbuncle/control.token)
printf 'auth: Bearer %s\n{"jsonrpc":"2.0","method":"engine_info","id":1}\n' "$TOKEN" \
  | socat - UNIX-CONNECT:/run/carbuncle/control.sock | jq '.result'
```

---

## 7. トラブルシュート

| 症状 | 確認 |
|------|------|
| 起動直後に exit / restart ループ | `journalctl -u carbuncle-resolver` を見る。`EPERM` / `seccomp` 系なら §3.3 の `SystemCallFilter` がきつすぎる。`Address already in use` なら 53 を他の resolver (systemd-resolved 等) が握っている。`root hints file not found` なら §3.2 の named.root が無い |
| port 53 を bind できない | `AmbientCapabilities=CAP_NET_BIND_SERVICE` が効いているか。`systemd-resolved` を止める / `DNSStubListener=no` |
| SQLite が書けない | `telemetry.db_path` のディレクトリが `ReadWritePaths` に入っているか。`/var/lib/carbuncle` が `carbuncle` 所有か |
| control socket が無い / 繋がらない | [`control-plane.md`](control-plane.md) §7。`/run/carbuncle` の権限と group |
| どの名前も即座に SERVFAIL | root hints が渡っていない。`systemctl cat carbuncle-resolver` で `ExecStart` に `--root-hints` があるかを見る (§3.2) |
| SERVFAIL が多い | telemetry SQLite で `rcode = 2` を集計 ([`telemetry-schema.md`](telemetry-schema.md) §4)。上流 / root hints / ネットワークを疑う |
| 特定の名前だけ引けない | `carbuncle-resolve <name> --root-hints ...` で root から単発解決して切り分け。`--no-qmin` と比較して QMIN 起因かを確認 (§8.1) |
| メモリ / CPU の sizing | [`ractor-engine.md`](ractor-engine.md) §2 の推奨値 (`iterators` / `workers` / `cache.max_entries`) |

---

## 8. 手元ツール (resolve / telemetry CLI)

デーモンとは独立に動く 2 つのスタンドアロン CLI。どちらも稼働中の resolver を妨げない
(`carbuncle-resolve` は別プロセスで bind せず解決、`carbuncle-telemetry` は SQLite を
read-only で開く)。

### 8.1 `carbuncle-resolve` — 単発 iterative 解決

root hints から 1 つの名前を iterative 解決して結果を表示する。policy / blocklist を
適用しない**純粋な名前解決**なので、「上流が怪しい」「QMIN で特定ゾーンが引けない」と
いった解決バグの切り分けに使う。QNAME minimization は既定 on (デーモンと同じ挙動)。

```sh
# dig 風テキスト (;; status / ;; QUESTION / ;; ANSWER / ;; AUTHORITY)
bundle exec exe/carbuncle-resolve www.youtube.com --type A \
  --root-hints /etc/carbuncle/named.root

# JSON
bundle exec exe/carbuncle-resolve example.com --type A --json \
  --root-hints /etc/carbuncle/named.root

# QMIN を切って full-qname 解決と比較 (QMIN 起因かの切り分け)
bundle exec exe/carbuncle-resolve sub.example.com --no-qmin \
  --root-hints /etc/carbuncle/named.root
```

- 主要オプション: `--type`(`A` 既定 / `AAAA` `NS` `CNAME` `MX` `TXT` `SOA` `PTR`
  `SRV`、数値 `65` や `TYPE65` も可)、`--root-hints PATH`(**必須**)、
  `--qmin` / `--no-qmin`(既定 on)、`--json`、`--help`、`--version`。
- exit code: 応答が得られれば 0(RCODE は出力に載る)、引数エラー / 内部例外で 2。

### 8.2 `carbuncle-telemetry` — telemetry サマリ

稼働中 resolver の telemetry SQLite を read-only で開き、総計 / 直近時間別 /
top blocked / DB サイズのサマリを出す。

```sh
# テキストのサマリ表 (直近 24h)
bundle exec exe/carbuncle-telemetry --db /var/lib/carbuncle/stats.db --hours 24

# JSON (直近 6h、top 20)
bundle exec exe/carbuncle-telemetry --db /var/lib/carbuncle/stats.db \
  --hours 6 --top 20 --json
```

- 主要オプション: `--db PATH`(既定 `/var/lib/carbuncle/stats.db`)、`--hours N`
  (既定 24、1 以上)、`--top N`(既定 10、1 以上)、`--json`、`--help`、`--version`。
- 集計は UTC 時バケット単位、per-hour の時刻表示はローカル TZ。トラフィックの無い時間は
  ゼロ行で補完される。`--json` の詳細スキーマは
  `lib/carbuncle/resolver/shared/telemetry_summary.rb` を参照。
- exit code: 成功 0、DB 不在 / SQLite エラー / 引数エラーで 2。`contract_version` が
  期待値と違う場合は警告を出して続行する。

> **WAL 注意**: `mode=ro` で稼働中の WAL DB を読むと未チェックポイント分が見えず僅かに
> 古い場合がある(サマリ用途では許容)。`-shm` が読めない環境では権限エラーになりうる。

生スキーマや SQL を直接叩く方法は [`telemetry-schema.md`](telemetry-schema.md) を参照。

---

## 9. 家庭内 dogfooding

Phase 2 の完了基準には「家庭内 LAN で secondary DNS として 7 日連続稼働、再起動 0、
SERVFAIL < 0.1%、SQLite < 1 GB」が含まれる (spec §2.5)。観測ログ・incident・最終
SQLite サイズ実測は `運用ログ (非公開)` に記録する (運用後に確定)。

---

## 10. Raspberry Pi (aarch64) ネイティブ deploy

家庭内 Pi (Pi 4/5 + 64bit OS) で secondary DNS として動かすための具体手順。
**Pi 上でビルドする**前提 (ARM の C 拡張をクロスビルドするより素直)。§1〜§7 の
generic な手順を Pi 向けに具体化したもの。

### 9.1 前提確認

```sh
uname -m            # => aarch64
cat /etc/os-release # Debian bookworm (Pi OS 64bit) / Ubuntu
```

### 9.2 ビルド依存

```sh
sudo apt update
sudo apt install -y git build-essential libsqlite3-dev libyaml-dev \
  libssl-dev zlib1g-dev libffi-dev libreadline-dev autoconf
```

`libsqlite3-dev` / `libyaml-dev` は sqlite3・psych のビルドに必須。残りは
Ruby 本体ビルド用。

### 9.3 Ruby をシステム prefix に

Pi OS の apt Ruby は 3.1 系。systemd の `User=carbuncle` から exec できるよう、
ユーザローカル (rbenv) ではなく `/opt/ruby/<版>` に置く (現行は 4.0.9)。

```sh
git clone https://github.com/rbenv/ruby-build.git /tmp/ruby-build
sudo PREFIX=/usr/local /tmp/ruby-build/install.sh
sudo ruby-build 4.0.9 /opt/ruby/4.0.9    # Pi 4/5 で ~15分
# "definition not found" なら ruby-build を git pull して再実行
sudo chown -R "$USER": /opt/ruby/4.0.9   # §9.8 の hook が sudo なしで gem install できるように
```

### 9.4 carbuncle のビルド + gem install

```sh
sudo git clone <carbuncle repo> /opt/carbuncle/src
cd /opt/carbuncle/src
export PATH=/opt/ruby/4.0.9/bin:$PATH

gem install bundler
bundle lock --add-platform aarch64-linux   # lock に arm64 を追加
bundle install

gem build carbuncle.gemspec                  # gemspec は git ls-files を呼ぶので git repo 必須
gem install carbuncle-*.gem
sudo ln -sfn /opt/ruby/4.0.9/bin/carbuncle-resolver /usr/local/bin/carbuncle-resolver
carbuncle-resolver --version
```

どの Ruby で動くかは、`/usr/local/bin/carbuncle-resolver` の指す先 (gem install が
生成する binstub) の shebang で決まる。

`gem install` 済みなら `require "carbuncle"` は RubyGems 経由で解決するので、実行時に
bundler や checkout 依存はない (unit の `ExecStart=/usr/local/bin/carbuncle-resolver`
がそのまま使える)。

### 9.5 unit・ユーザ・設定

§3 (systemd インストール) と §4 (設定ファイル) に従う。`/etc/carbuncle/resolver.yaml`
は `listen` を 53、`telemetry.db_path` を設定すること (未設定だと SQLite 無効)。

### 9.6 port 53 の競合解消

Pi OS / Ubuntu では `systemd-resolved` が 53 を握っていることが多い:

```sh
# Ubuntu 系: stub listener を無効化
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf
sudo systemctl restart systemd-resolved
sudo ss -ulpn 'sport = :53'   # 53 が空いたか確認
```

### 9.7 起動

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now carbuncle-resolver
journalctl -u carbuncle-resolver -f
dig @127.0.0.1 example.com.   # Pi 自身 → 別端末から @<PiのIP>
```

最後にルータの secondary DNS に Pi の IP を登録 → dogfooding 開始。

### 9.8 GitHub を経由しない git push deploy

開発マシンから Pi へ直接 push して、2 回目以降の更新を自動デプロイする構成。

**Pi 側 (一度だけ):**

```sh
# SSH ユーザ (例: pi) 所有で bare repo を作る
git init --bare /opt/carbuncle/repo.git
# bare を実体としてローカル clone (これが build 対象。.git を持つので gemspec が動く)
git clone /opt/carbuncle/repo.git /opt/carbuncle/src
```

`/opt/carbuncle/repo.git/hooks/post-receive` (`chmod +x` する):

```sh
#!/bin/sh
set -eu
# A push exports GIT_DIR / GIT_QUARANTINE_PATH / etc. into the hook; they would
# hijack the git commands run against the work tree below (symptom:
# "fatal: not a git repository: '.'"). Clear them first.
unset $(git rev-parse --local-env-vars)

WORK=/opt/carbuncle/src
export PATH=/opt/ruby/4.0.9/bin:$PATH   # Ruby を上げたらここも変える (§9.9)

git -C "$WORK" fetch origin
git -C "$WORK" reset --hard origin/main
cd "$WORK"
bundle install
gem build carbuncle.gemspec
gem install carbuncle-*.gem
sudo systemctl restart carbuncle-resolver
echo "deployed $(git -C "$WORK" rev-parse --short HEAD)"
```

**開発マシン側:**

```sh
ssh-copy-id user@resolver-host.local
git remote add pi ssh://user@resolver-host.local/opt/carbuncle/repo.git
git push pi main     # push → 自動で checkout → gem build → gem install → restart
```

注意点:

- **gemspec の `git ls-files`**: `carbuncle.gemspec` はファイル列挙に `git ls-files -z`
  を使うため、build する作業ツリーが `.git` を持つ git repo である必要がある (Dockerfile
  が `git init` を合成しているのと同じ理由)。「bare + 作業用 clone」構成はこれを満たす。
  bare へ直接 `git --work-tree ... checkout` する方式は `git ls-files` が GIT_DIR を見失い
  `gem build` が失敗しやすいので避ける。
- **sudo**: フックは push してきた SSH ユーザ権限で動く。`systemctl restart` には root が
  要るので sudoers に絞った NOPASSWD を 1 行:
  ```
  pi ALL=(root) NOPASSWD: /usr/bin/systemctl restart carbuncle-resolver
  ```
  (`/opt/ruby/<版>` を SSH ユーザ所有にしておけば `gem install` の sudo は不要、§9.3)
- **失敗時の安全性**: `set -e` でフック途中失敗時は restart まで到達しないので、稼働中の
  サービスは古い gem のまま動き続ける。
- **古い hook の `bundle exec rake compile`**: C 拡張を削除した (ADR-065) ので compile
  タスクはもうない。この行が残った hook では push deploy がそこで止まる (上のとおり稼働中の
  サービスは無事)。行を消す。
- **シンプル版**: 自動化不要なら、bare に `git push pi main` だけして Pi に SSH し手で
  deploy しても良い。あるいは非 bare repo で `git config receive.denyCurrentBranch
  updateInstead` にすると push で work tree が即更新される (build/restart は別途)。

### 9.9 Ruby を上げる

本番の Ruby を決めている場所は 3 つあり、**3 つとも**新しい版に向ける:

| 場所 | 決めていること |
|------|----------------|
| `/opt/ruby/<版>` | Ruby 本体 |
| `/usr/local/bin/carbuncle-resolver` の symlink 先 | systemd が起動する binstub。その shebang の Ruby で動く |
| `post-receive` の `export PATH=/opt/ruby/<版>/bin` | push deploy がどの Ruby に gem install するか |

**hook を変え忘れると deploy が黙って効かなくなる**: symlink だけ新しい版に向けると、
次の push は古い Ruby に gem install し、サービスは新しい Ruby 側の古い carbuncle の
まま restart する。hook は最後に `deployed <sha>` を出すので気づけない。

旧版は消さずに残し、ロールバックに使う。以下は 4.0.4 → 4.0.9 の例:

```sh
# 1. Ruby を入れる (§9.3)。ここまではサービスに影響しない
sudo ruby-build 4.0.9 /opt/ruby/4.0.9
sudo chown -R "$(stat -c %U:%G /opt/ruby/4.0.4)" /opt/ruby/4.0.9

# 2. 新しい Ruby に carbuncle を入れる
cd /opt/carbuncle/src
export PATH=/opt/ruby/4.0.9/bin:$PATH; hash -r
bundle install
gem build carbuncle.gemspec
gem install ./carbuncle-0.1.0.gem
head -1 /opt/ruby/4.0.9/bin/carbuncle-resolver   # => #!/opt/ruby/4.0.9/bin/ruby

# 3. symlink と hook を同時に切り替えて restart
sudo ln -sfn /opt/ruby/4.0.9/bin/carbuncle-resolver /usr/local/bin/carbuncle-resolver
sed -i 's|/opt/ruby/[0-9.]*/bin|/opt/ruby/4.0.9/bin|' /opt/carbuncle/repo.git/hooks/post-receive
sudo systemctl restart carbuncle-resolver

# 4. 動いている Ruby を確認
sudo readlink /proc/$(systemctl show -p MainPID --value carbuncle-resolver)/exe
# => /opt/ruby/4.0.9/bin/ruby
```

ロールバックは手順 3 を旧版のパスで実行し直す。
