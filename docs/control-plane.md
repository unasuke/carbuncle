# Carbuncle DNS — Control Plane 運用ガイド

Phase 2 spec §6.3 / §6.4 — 稼働中の resolver を操作・問い合わせするための IPC
エンドポイント (Unix domain socket 上の JSON-RPC 2.0) の使い方。

**正典 (source of truth) は分けて管理している。** 各メソッドの `params` / `result` /
`error` の確定スキーマは [`control/openapi.yaml`](../control/openapi.yaml) を参照。
本書は接続方法・認証・呼び出し例・トラブルシュートに集中し、スキーマは重複させない。

- JSON-RPC ディスパッチャ実装: [`lib/carbuncle/resolver/engines/ractor/control_plane_ractor.rb`](../lib/carbuncle/resolver/engines/ractor/control_plane_ractor.rb)
- contract 定数: [`lib/carbuncle/resolver/shared/contract.rb`](../lib/carbuncle/resolver/shared/contract.rb)
- contract テスト: [`test/control/test_openapi_contract.rb`](../test/control/test_openapi_contract.rb)

---

## 1. エンドポイント

| 項目 | 値 | 設定キー |
|------|----|----|
| transport | line-delimited JSON-RPC 2.0 over UDS | — |
| socket | `/run/carbuncle/control.sock` (default) | `control.ipc_socket` |
| socket mode | `0660` | (固定) |
| token file | なし (未設定なら認証しない) | `control.token_file` |

```yaml
# /etc/carbuncle/resolver.yaml
control:
  ipc_socket: /run/carbuncle/control.sock
  token_file: /run/carbuncle/control.token
```

socket は resolver の UID:GID (`carbuncle:carbuncle`) が `0660` で所有し、親の
`/run/carbuncle` は `0750`。呼び出す側 (operator) は `carbuncle` group に属しているか
root である必要がある ([`operations.md`](operations.md) §3.1)。

---

## 2. 認証 (Bearer token)

`control.token_file` が設定されていると、resolver は起動時に 64 文字の hex
トークン (`SecureRandom.hex(32)`) を生成し、そのファイルに **mode 0640 + 末尾改行付き**
で書き出す。`token_file` が未設定ならトークンを作らず、**認証しない** (auth 行は不要)。
その場合は socket のパーミッション (§1) だけが守りになる。

書き出し先は CLI フラグ `--write-token PATH` で上書きできる (YAML の
`control.token_file` より優先)。例: `carbuncle-resolver --config ... --write-token /run/carbuncle/control.token`。

接続したら、JSON-RPC リクエストを送る **前に 1 行目** として次のフレームを送る
(ADR-025):

```
auth: Bearer <64-char-hex>
```

- `auth:` プレフィックスは **大文字小文字を問わない**。`Bearer ` キーワードは
  完全一致。
- トークン比較は `OpenSSL.fixed_length_secure_compare` による定数時間比較。
- auth 行とリクエスト行は、**それぞれ 1 行全体を 2 秒以内**に送ること。間に合わない、
  または 1 行が 64 KiB を超えると、サーバはエラーを返さずに接続を切る (ADR-025 の訂正)。
- FiberEngine は同時に 16 接続までしか受けない。超えた接続はすぐ閉じられる。
- トークンが設定されているのに auth 行が無い / 不正 / 不一致なら `-32001
  unauthorized` を返して接続を閉じる。

トークンの読み出し (末尾改行を除く):

```sh
TOKEN=$(cat /run/carbuncle/control.token)
```

---

## 3. メソッド一覧 (contract_version 1)

`params` / `result` の詳細スキーマは `control/openapi.yaml` を参照。ここでは概要のみ。

| method | 概要 | 副作用 |
|--------|------|--------|
| `engine_info` | engine 名 / version / `contract_version` / 起動時刻 / uptime | なし。**consumer は最初にこれで contract_version を pin する** |
| `stats` | Telemetry Ractor の in-memory カウンタ snapshot | なし。キーは open-ended (未知キーを許容すること) |
| `get_config` | 現行 Config の snapshot。`control.token` は `******` でマスク | なし |
| `set_config` | full-replace。検証と差分の確認だけで、何も反映しない | なし。§5 参照 |
| `reload_policy` | blocklist / allowlist の再読み込みを非同期トリガ | Policy Gate reload。idempotent |
| `flush_cache` | 中央 LRU を全消去 + worker-local flush をブロードキャスト | idempotent |

---

## 4. 呼び出し例

### 4.1 socat (raw)

auth 行 + JSON-RPC 行を改行区切りで流し込む。`engine_info` の例:

```sh
TOKEN=$(cat /run/carbuncle/control.token)
printf 'auth: Bearer %s\n{"jsonrpc":"2.0","method":"engine_info","id":1}\n' "$TOKEN" \
  | socat - UNIX-CONNECT:/run/carbuncle/control.sock
```

`stats` を取って `jq` で整形:

```sh
TOKEN=$(cat /run/carbuncle/control.token)
printf 'auth: Bearer %s\n{"jsonrpc":"2.0","method":"stats","id":1}\n' "$TOKEN" \
  | socat - UNIX-CONNECT:/run/carbuncle/control.sock \
  | jq '.result'
```

> `stats` の `queries_tcp_fallback` は、上流応答が TC=1 (切り詰め) で TCP へフォール
> バックした回数 (RFC 7766、ADR-042)。DNSSEC 有効時にこれが増えていれば、大きな
> DNSKEY/RRSIG を TCP で取得できている証拠 (0 のまま検証が `insecure` 続きなら TCP 到達性を疑う)。

> `upstream.adot` を有効にしていると、`stats` に `adot_*` の 7 項目が加わる (状態表の
> 内訳、開いている接続数、probe の待ち行列、上限に当たった回数)。意味は `docs/adot.md`
> §観測。

`set_config` (full-replace なので config 全体を渡す):

```sh
TOKEN=$(cat /run/carbuncle/control.token)
printf 'auth: Bearer %s\n{"jsonrpc":"2.0","method":"set_config","params":{"config":%s},"id":1}\n' \
  "$TOKEN" "$(cat /etc/carbuncle/resolver.yaml | ruby -ryaml -rjson -e 'puts JSON.generate(YAML.safe_load(STDIN.read))')" \
  | socat - UNIX-CONNECT:/run/carbuncle/control.sock
```

### 4.2 Ruby ワンライナー

```ruby
require "socket"
require "json"

token = File.read("/run/carbuncle/control.token").chomp
sock  = UNIXSocket.new("/run/carbuncle/control.sock")
sock.puts("auth: Bearer #{token}")
sock.puts(JSON.generate(jsonrpc: "2.0", method: "engine_info", id: 1))
puts sock.gets   # => {"jsonrpc":"2.0","result":{...},"id":1}
sock.close
```

---

## 5. set_config は確認だけ

`set_config` は **full-replace** セマンティクスで、**検証と差分の確認だけ**を行う。
設定を変えるには、YAML を書き換えて resolver を再起動する。ブロックリストの中身の
更新は `reload_policy` (または定期再読込) を使う。

1. 渡された config を起動時と同じ検証と組み立てに通す。ブロックリストのファイルが
   無い、limits の値が範囲外、などは `-32003 validation_failed`、`data.errors` に
   `{path, message}`。
2. 現行 snapshot と deep-diff し、差分のあるトップレベルキーがあれば、どのキーでも
   `-32002 restart_required` を返し、`data.fields` に列挙する。
3. 差分が無ければ `{accepted: true, applied: []}`。

`control.token` は両側を伏せて比べるので、`get_config` の結果やディスクの YAML を
そのまま送り返しても差分にならない。書き換えた YAML を再起動の前に検証する用途に使える。

---

## 6. エラーコード

| code | name | 意味 |
|------|------|------|
| `-32001` | unauthorized | auth 行が無い / 不正 / トークン不一致 |
| `-32002` | restart_required | `set_config` の config が現行の設定と違う (反映には再起動が要る) |
| `-32003` | validation_failed | `set_config` の config が起動時の検証を通らない |
| `-32700` | parse error | JSON 不正 (標準 JSON-RPC) |
| `-32601` | method not found | 未知メソッド (標準) |
| `-32603` | internal error | サーバ内部例外 (標準) |

`-32600` / `-32602` も標準どおり返りうる。詳細は `control/openapi.yaml` の `errors`
セクション。

---

## 7. トラブルシュート

| 症状 | 確認 |
|------|------|
| `unauthorized` (-32001) | `control.token` の中身と auth 行のトークンが一致するか。ファイル末尾改点を `chomp` しているか。resolver 再起動でトークンは再生成される |
| 接続がすぐ切れる / 無応答 | auth 行とリクエストを 2 秒以内に送っているか。socket パスが正しいか (`control.ipc_socket`) |
| `Permission denied` で socket に繋がらない | 呼び出しユーザが socket (mode 0660) の group に属しているか。token file (0640) を読めるか |
| `stats` のキーが想定と違う | キーは open-ended。未知キーを許容する実装にすること (openapi `additionalProperties: true`) |
| socket ファイルが無い | resolver が起動済みか。`control.ipc_socket` のディレクトリ (`/run/carbuncle`) が存在し書き込み可能か ([`operations.md`](operations.md) の RuntimeDirectory 参照) |
