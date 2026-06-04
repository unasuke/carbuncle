# Carbuncle DNS — 運用ガイド (デプロイ / systemd / トラブルシュート)

Phase 2 spec §6.5 / §6.6 / design doc §9.3.8 / §9.4.2 — resolver をホストに
デプロイし、systemd 配下で動かすための手順。

関連ドキュメント:
- telemetry SQLite の読み方 → [`telemetry-schema.md`](telemetry-schema.md)
- control plane (socket / token / JSON-RPC) → [`control-plane.md`](control-plane.md)
- RactorEngine の sizing / 内部構成 → [`ractor-engine.md`](ractor-engine.md)

> **状態の注記:** systemd unit ファイル (`deploy/systemd/carbuncle-resolver.service`
> / `.sysusers` / `.tmpfiles`) はリポジトリに同梱済み。`systemd-analyze verify` は
> ディレクティブ妥当性 OK (dev 環境ではバイナリ未インストールの警告のみ)。実機での
> 7 日連続稼働検証と P2-S2 サンドボックス syscall 検証は Phase 2 残作業。

---

## 1. 動作環境

- **公式サポート**: Linux のみ (Ubuntu LTS / Debian stable で確認)。macOS は開発時の
  best-effort のみ ([`ractor-engine.md`](ractor-engine.md) §1)。
- **Ruby**: 4.0.4 以上 (+PRISM 推奨)。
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

ランタイムディレクトリ `/run/carbuncle` は `carbuncle` 所有・group は
`carbuncle-web` (control socket / token をその group が読めるように)。
`systemd-tmpfiles` 形式 (`deploy/systemd/carbuncle-resolver.tmpfiles`):

```
d /run/carbuncle 0750 carbuncle carbuncle-web -
```

適用:

```sh
sudo cp deploy/systemd/carbuncle-resolver.sysusers  /etc/sysusers.d/carbuncle-resolver.conf
sudo cp deploy/systemd/carbuncle-resolver.tmpfiles  /etc/tmpfiles.d/carbuncle-resolver.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create
```

> `StateDirectory=carbuncle` / `RuntimeDirectory=carbuncle` を service unit が指定して
> いるため、systemd 自身も起動時に `/var/lib/carbuncle` (0750) と `/run/carbuncle`
> (0750) を用意する。tmpfiles はそれより前のタイミング (再起動をまたいだ group 設定
> など) を担保する補完。

### 3.2 バイナリと設定

- 実行ファイル: `carbuncle-resolver` を `/usr/local/bin/` に置く (gem install 時の
  `exe/carbuncle-resolver`)。
- 設定: `/etc/carbuncle/resolver.yaml` を用意 (§4)。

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
ExecStart=/usr/local/bin/carbuncle-resolver --config /etc/carbuncle/resolver.yaml
Restart=on-failure
RestartSec=2s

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
- `SystemCallFilter=@system-service` で syscall を絞る。bind / sqlite3 が EPERM で
  落ちないことは P2-S2 spike (`spikes/phase2/p2_s2.md`、Phase 2 残作業) で auditctl 検証
  して `SystemCallFilter` を補完する想定。サンドボックスを足して落ちたら、まず
  `journalctl` の `EPERM` / `seccomp` を疑い、`systemd-analyze syscall-filter` で
  確認する。
- `ReadWritePaths` は SQLite (`/var/lib/carbuncle`) と control socket (`/run/carbuncle`)
  の 2 つだけ。`ProtectSystem=strict` で他は read-only。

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
engine: ractor

listen:
  udp: ["0.0.0.0:53"]    # default は 127.0.0.1:5353 (udp+tcp)
  tcp: ["0.0.0.0:53"]

cache:
  max_entries: 100000     # default 100_000
  worker_local_size: 1000 # default 1000

policy:
  block_mode: nxdomain    # nxdomain | null | refused
  refresh_interval: 86400
  # blocklists: [{type: plain, path: /etc/carbuncle/blocklist.txt}]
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

- CLI フラグ (`--listen` / `--log-level` / `--block-mode` / `--write-token` 等) は
  YAML より優先される。全フラグは `carbuncle-resolver --help`。
- `--write-token PATH` は起動時生成トークンの書き出し先を上書きする
  (`control.token_file` の override、[`control-plane.md`](control-plane.md) §2)。
- `telemetry.db_path` を設定しない限り SQLite ファイルは作られない
  ([`telemetry-schema.md`](telemetry-schema.md) §1)。
- 起動時、`control.token_file` に 64 文字 hex トークンが mode 0640 で書き出される
  ([`control-plane.md`](control-plane.md) §2)。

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
| 起動直後に exit / restart ループ | `journalctl -u carbuncle-resolver` を見る。`EPERM` / `seccomp` 系なら §3.3 の `SystemCallFilter` がきつすぎる。`Address already in use` なら 53 を他の resolver (systemd-resolved 等) が握っている |
| port 53 を bind できない | `AmbientCapabilities=CAP_NET_BIND_SERVICE` が効いているか。`systemd-resolved` を止める / `DNSStubListener=no` |
| SQLite が書けない | `telemetry.db_path` のディレクトリが `ReadWritePaths` に入っているか。`/var/lib/carbuncle` が `carbuncle` 所有か |
| control socket が無い / 繋がらない | [`control-plane.md`](control-plane.md) §7。`/run/carbuncle` の権限と group |
| SERVFAIL が多い | telemetry SQLite で `rcode = 2` を集計 ([`telemetry-schema.md`](telemetry-schema.md) §4)。上流 / root hints / ネットワークを疑う |
| メモリ / CPU の sizing | [`ractor-engine.md`](ractor-engine.md) §2 の推奨値 (`iterators` / `workers` / `cache.max_entries`) |

---

## 8. 家庭内 dogfooding

Phase 2 の完了基準には「家庭内 LAN で secondary DNS として 7 日連続稼働、再起動 0、
SERVFAIL < 0.1%、SQLite < 1 GB」が含まれる (spec §2.5)。観測ログ・incident・最終
SQLite サイズ実測は `docs/phase2-dogfood.md` に記録する (運用後に確定)。
