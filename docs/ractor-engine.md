# Carbuncle RactorEngine — 運用 + 寄稿ガイド

Phase 1.5 spec §6.10 / Q8 — RactorEngine の運用者向け解説と寄稿者向け
ドキュメントを 1 ファイルに 2 部構成でまとめたもの。

> **既定エンジンではない** (ADR-073)。本番は `engine: fiber` (既定) で動いている。
> RactorEngine は `engine: ractor` を明示したときだけ使われ、Supervisor が起動されて
> いないので、死んだ Ractor は再生成されない。

## 読者

- **運用者** (家庭内 / 小規模 LAN で carbuncle を立てたい人): Part I (§1〜§4) を読む
- **寄稿者** (RactorEngine のコードに手を入れる人): §1〜§4 を読んだ上で Part II (§5〜§8) も読む

---

# Part I: 運用

## §1 動作環境

- **公式サポート**: Linux のみ (Ubuntu LTS / Debian stable で CI 動作確認)
- **Ruby**: 4.0.4 以上 (+PRISM 推奨)
- macOS は開発時の best-effort のみ。`SO_REUSEPORT` の意味論が違う (BSD 旧互換) ので、複数 Listener を立てると挙動が違う

## §2 sizing 推奨値

config (`/etc/carbuncle/resolver.yaml` または `--workers` などの CLI フラグ) で以下を設定:

| 設定キー | デフォルト | 推奨範囲 |
|----------|-----------|----------|
| `engine.iterator_count` | `Etc.nprocessors * 2` (Phase 1 Q16) | 8〜32 |
| `listen.workers_per_listener` | `Etc.nprocessors * 4` (Phase 1 Q2) | 16〜64 |
| `cache.max_entries` | 100,000 | 家庭内なら default で十分 |
| `cache.worker_local_size` | 1,000 (Phase 1 Q35) | 256〜4,096 |

家庭内 (< 5,000 qps、< 50 端末) は default のままで OK。CPU が貧弱なホスト
(Raspberry Pi 等) は `iterator_count` / `workers_per_listener` を少なめに。

## §3 systemd / journalctl

(Phase 2 で systemd unit がリポジトリ同梱予定。Phase 1.5 時点ではドラフト)

```
sudo cp deploy/systemd/carbuncle-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now carbuncle-resolver
sudo journalctl -u carbuncle-resolver -f
```

ログは JSON 構造化、journald で `_SYSTEMD_UNIT=carbuncle-resolver.service` で
絞れる。`logging.level` の切替 (info / debug / warn / error) は config で。
本番 default は `info`。

## §4 トラブルシュート

### "Ractor が hang した" 系

- まず `Engine#stats` を見て counter が止まっているかどうかを確認
  ```sh
  echo '{"jsonrpc":"2.0","method":"stats","id":1}' | socat - UNIX-CONNECT:/run/carbuncle/control.sock
  ```
- **Supervisor は起動されていない** (ADR-021 / ADR-073)。Ractor が死んでも再生成
  されず、`supervisor.ractor_died` も出ない。起動時の `driver.ractor_unsupervised`
  (warn) はこのことを示す。本番は `engine: fiber` (既定) を使う
- Ractor 内の例外は `journalctl -u carbuncle-resolver | grep error` で
  iterator.unexpected_error などを拾う。止まった Ractor を戻すにはプロセスを
  再起動する

### SERVFAIL が増えた

- `Engine#stats` の `queries_servfail` カウンタを観察
- 上流到達不可: tcpdump / `dig` で直接上流に届くか確認
- FetchLimiter キュー溢れ: Phase 2 で telemetry に `fetch_limiter.queued` event
  が入ったら確認しやすくなる
- Cache hit ratio が低い: `cache_hits` / `cache_misses` 比率を見る。
  P1-S3 の per-key invalidation 切替条件 (hit ratio < 80% @ QPS > 1000) を
  超えたら Phase 3 で対応

### blocklist の更新が反映されない

- Control Plane に reload_policy を投げる
  ```sh
  echo '{"jsonrpc":"2.0","method":"reload_policy","id":1}' | socat - UNIX-CONNECT:/run/carbuncle/control.sock
  ```
- Policy Gate Ractor の `policy.reload` event が JSON ログに出ているか確認

---

# Part II: 寄稿

## §5 設計概要

RactorEngine は **設計層 (Pure) と並行性層 (Engine) の分離** を貫いている:

- **Pure 層** (`lib/carbuncle/resolver/pure/`): wire codec、iterative 状態機械、policy matcher、cache LRU — I/O も Ractor も知らない関数群
- **Engines::Ractor 層** (`lib/carbuncle/resolver/engines/ractor/`): Pure 層を Ractor 内で駆動する I/O / 並行性プリミティブ

設計の詳細は `dns-resolver-design.md` §3 / §4 / §7、Phase 1 spec
`dns-resolver-phase1-spec.md` §6 を参照。

## §6 Ractor API の罠 (P1-S2 で発見)

Ruby 4.0.4 の Ractor は実験的 API でいくつかの制約がある。寄稿時にハマる前に
把握しておく:

### `Ractor.receive(timeout:)` / `Ractor.select(..., timeout:)` は未サポート

タイマー系処理は本書通り **Thread + Queue + socket close フォールバック** で
代替する (ADR-022)。具体的には Policy Gate Ractor の周期 fetch は内部 Thread
で sleep + send_to_self、Listener の stop シグナルは socket close で IOError
を induce する。

### `Ractor.send` (クラスメソッド) は `Object#send` と衝突

```ruby
# NG (TypeError: not a symbol nor a string):
Ractor.send(target_ractor, :stop)

# OK:
target_ractor << :stop
# OR:
target_ractor.send(:stop)  # Ractor#send (instance method)
```

新規コードは **`<<` shovel 演算子** で統一する。コードレビュー時に
`Ractor.send(` を見つけたら指摘する。

### Ractor block は `self` を持たない / outer variable を capture できない

```ruby
# NG:
SOME_CONST = "abc"
Ractor.new { puts SOME_CONST }  # ArgumentError on isolation

# OK:
Ractor.new("abc") { |s| puts s }
```

module method を Ractor block 内で呼ぶときは **完全修飾名** で:

```ruby
# NG (NoMethodError):
Ractor.new { sock = build_socket(:udp, "127.0.0.1", 0) }

# OK:
Ractor.new { sock = Carbuncle::Resolver::Engines::Ractor::Listener.build_socket(...) }
```

### `Ractor.receive_if` も未サポート (Ruby 4.0.4)

`Ractor.receive` は単に inbox 先頭から FIFO で 1 件取るだけ。filter 付き受信
は **self に re-send する** パターンで実装する:

```ruby
def receive_for(allowed_firsts)
  loop do
    msg = Ractor.receive
    return msg if msg.is_a?(Array) && allowed_firsts.include?(msg.first)
    Ractor.current << msg  # 末尾に戻す
  end
end
```

Iterator (`lib/.../engines/ractor/iterator.rb`) でこのパターンを使っている。

## §7 Ractor 間メッセージ追加の規約

新しいメッセージ型を追加するとき:

1. `lib/.../engines/ractor/messages.rb` に `Data.define` で型を追加
2. **shareable 確認**: 中身が String / Symbol / 数値 / Data.define / frozen Array
   ならそのまま shareable。IPAddr / Wire RR 等は `.freeze` してから格納
3. 受け取り側の Ractor handler の case 文に分岐を追加
4. `sig/.../messages.rbs` も追加 (Steep strict が要求)

## §8 デバッグ

### per-query Ractor 往復を見る

`logging.level = debug` で起動すると `ractor.msg` event が JSON ログに出る
(Phase 1.5 P1-S1 で追加):

```
{"ts":"...","level":"debug","component":"telemetry","event":"ractor.msg","payload":{"from":"iterator","to":"cache","op":"get","t":12345.67}}
```

`spikes/phase1/scripts/p1_s1_ractor_msg_overhead.rb` がログを parse して
per-query span を集計する。

### Ractor 内例外を見る

Ractor 内で発生した例外は `Ractor#value` を呼んだ時点で `Ractor::RemoteError`
として再 raise される。`Supervisor` (lib/.../engines/ractor/supervisor.rb)
は `Ractor.select(*ractors)` で例外を拾い `supervisor.ractor_died` event を
出す作りだが、**Engine から起動されていない** (`@supervisor = nil`、ADR-021 の
訂正) ので、今はこの経路は動かない。

### テスト時の Ractor リーク防止

`test/engines/ractor/support/ractor_runner.rb` の `RactorRunner` を minitest
setup/teardown で使う:

```ruby
def setup
  @runner = RactorRunner.new
end

def teardown
  @runner.teardown
end

def test_something
  ractor = @runner.register(:my_ractor, MyModule.spawn)
  # ...
end
```

teardown が `:stop` を broadcast + `Timeout.timeout(2) { r.value }` で join。

---

## 関連

- design doc `dns-resolver-design.md` §7 (RactorEngine 設計)
- Phase 1 spec `dns-resolver-phase1-spec.md` §6 (各 Ractor の実装ガイド)
- Phase 1.5 spike レポート: `spikes/phase1/p1_s1.md` (Ractor messaging) / `p1_s3.md` (WL invalidation) / `p1_s5.md` (Wire codec)
- ADR: 016 (fuzz) / 017 (Listener 構成) / 018 (WL invalidation) / 019 (Wire codec) / 020 (Coalescing key) / 021 (Restart backoff) / 022 (Ractor timeout フォールバック)
