# Carbuncle DNS — 設計ドキュメント

Pluggable Engine 方式 (RactorEngine / FiberEngine) による Full Service Resolver

## 0. このドキュメントの位置づけ

本書は Carbuncle DNS の **大方針を定める設計ドキュメント** である。実装の出発点となる「決定済みのアーキテクチャ・契約・制約・ADR」を集約することが目的で、各 Phase の細部 (関数シグネチャ、エラーメッセージ、テストケースの個別仕様) はここでは決めない。それらは Phase ごとに別途 `dns-resolver-phaseN-spec.md` などの **実装 spec** を起こし、本書を上位の参照点として作っていく。

本書を更新するのは次のいずれかに該当するときに限る:

- 横断的な決定 (Engine 抽象、契約、リソース上限の枠組み、Phase 構成) を変更・追加するとき
- 既出 ADR の前提が崩れたとき (新規 ADR の追加または既存 ADR の Supersede)
- Phase 別 spec が依存している大方針を変更するとき

逆に「Phase 1 の Iterator Ractor のメッセージ列の細部」「Telemetry の DDL の最終形」のような実装詳細は Phase spec 側に書き、本書では「契約として何を約束するか」のレベルに留める。

### 実装スタックの確定事項

| 項目 | 値 | 備考 |
|------|----|------|
| gem 名 | `carbuncle` | 既存スキャフォールドに合わせる |
| Ruby モジュールのトップレベル | `Carbuncle` | 下に `Carbuncle::Resolver::Pure` / `Carbuncle::Resolver::Engines::*` を配置 |
| C 拡張 | ~~当面は空のまま保持~~ → 持たない (ADR-065) | ~~`ext/carbuncle/` のスケルトンは残し、`Init_carbuncle` で `Carbuncle` モジュールを定義するのみ。具体的な C 化対象を決めたら個別 ADR を起こす~~ 空のスケルトンは削除した。C 化対象を決めたら個別 ADR で ext を作り直す |
| テストフレームワーク | Minitest | `test/` 配下。本書中の `spec/...` パスは `test/...` と読み替える (3.2 / 11.x も同様) |
| Web UI リポジトリ | `carbuncle-web` (別リポジトリ) | 本書では契約のみ扱う |

## 1. プロジェクト概要

### 目的

Ruby で full service resolver (DNSSEC 検証込みの再帰 DNS サーバ) を実装する。本質的な部分 (並行性モデル、iterative resolution、DNSSEC 検証、denylist) はフルスクラッチで作り、wire format の codec のような定型的な部分は標準添付の `resolv` を活用して省力化する (詳細は 2.5 / 4.1 / ADR-005)。**純粋ロジック層と並行性モデル層を分離**し、`RactorEngine` と `FiberEngine` の 2 つのバックエンドを切り替え可能にする。pi-hole 相当の domain denylist 機能と Web UI を備え、家庭内ネットワークで実運用しながら検証する。

### 設計の核

> **純粋層 (pure) + Engine 層 (impure)** という 2 層構造。
>
> 純粋層は wire format、状態機械、判定ロジックのみを持ち、I/O も並行性プリミティブも知らない。Engine 層が純粋層を「どう動かすか」を決める。

### スコープ

- IPv4/IPv6 両対応の UDP/TCP DNS サーバ (RFC 1034/1035)
- ルートヒントからの iterative resolution
- DNSSEC validation (RFC 4033-4035, 5155, 6840)
- QNAME minimization (RFC 9156)
- pi-hole 互換の denylist (hosts 形式、AdBlock 形式、plain 形式)
- 統計ダッシュボードとリスト管理 Web UI (別リポジトリ `carbuncle-web` として開発)
- resolver 本体が公開する Control Plane (IPC) と telemetry DB スキーマ
- DoT/DoH/DoQ upstream (将来的に)
- **2 つの Engine 実装 (RactorEngine / FiberEngine) の切り替え**

### 非スコープ (少なくとも初期)

- 権威 DNS サーバ機能
- zone transfer / dynamic update
- 大規模事業者向けのスケール (家庭内 < 5000 qps を想定)

### Engine 戦略

| Engine | 主用途 | 強み | 弱み |
|--------|--------|------|------|
| **FiberEngine** | 開発・デバッグ・リファレンス実装 | シンプル、デバッグしやすい、早期に動かせる | CPU bound に弱い (1 コア)、DNSSEC 重め |
| **RactorEngine** | 本番運用 (家庭内) | マルチコア、CPU bound に強い | 実装が複雑、Ruby バージョン依存の罠 |

両 Engine とも純粋層の同一実装を呼ぶため、**resolver としての挙動は同一**であることを保証する (conformance test を共通化)。

---

## 2. 設計原則

### 2.1 純粋層と Engine 層の分離

純粋層 (`Resolver::Pure`) は以下を満たす:

- I/O を一切持たない (socket、ファイル、時計に直接触らない)
- グローバル状態を持たない
- すべて関数または immutable な状態機械として実装
- 副作用が必要な操作は「effect descriptor」を返すだけ (Engine が解釈して実行)

Engine 層は以下を担う:

- I/O の実行 (socket recv/send、ファイル読み)
- 並行性プリミティブの選択 (Ractor / Fiber)
- コンポーネント間メッセージングまたは関数呼び出し
- 時刻、ランダム生成などの非決定性ソース

### 2.2 「Engine 切り替え」の意味

`RactorEngine` と `FiberEngine` は「同じインターフェースの実装」ではなく、**「同じ純粋層を使う 2 つのアプリケーション」**。コンポーネント構成も並行性モデルも別物であって、無理に共通 API を作らない。

切り替えの境界は最上位のみ:

```ruby
engine = case config.engine
         when :ractor then RactorEngine.new(config)
         when :fiber  then FiberEngine.new(config)
         end
engine.start
```

### 2.3 Ractor 配置のポリシー (RactorEngine 内)

> **I/O 境界に Ractor を置かず、状態境界に置く**

Ractor の旨味は GIL 回避による真の並列性。DNS resolver は I/O 待ちが支配的なので、ナイーブに「クエリごとに Ractor」とやっても性能上のメリットは薄い。以下を Ractor 化の判断基準とする:

- **CPU を食う処理** (パース、暗号検証、リスト判定) → 並列化メリットあり
- **状態を持つ処理** (キャッシュ、denylist、統計) → メッセージング境界として隔離
- **純粋な I/O 待ち** → Ractor 内で完結させる

### 2.4 共有不可制約への対処 (RactorEngine 内)

- 状態を持つコンポーネントは単一の owner Ractor を持つ
- 大きな読み取り専用データは `Ractor.make_shareable` で frozen 化して配布
- 更新は「新しい frozen 構造を作って参照を差し替える」CoW スタイル
- Socket は Ractor 間で共有不可、各 Listener が自前 socket を持つ (`SO_REUSEPORT`)

### 2.5 依存の最小化と「フルスクラッチ」の線引き

Ractor 内では多くの gem が動かないため、純粋層は標準添付ライブラリのみに依存する: `json`、`openssl`、`socket`、そして **`resolv`**。

「フルスクラッチ」はプロジェクトの本質的な部分 — 並行性モデル (Ractor/Fiber)、Engine 抽象、iterative resolution の状態機械、DNSSEC 検証ロジック、denylist/policy — に適用する方針であって、すべてのバイトを手で書くことではない。wire format の encode/decode のような定型的で「正しく書けて当たり前」の部分は、標準添付の `Resolv::DNS::Message` を `Pure::Wire` の内部実装として活用し、省力化する。

ただし `resolv` の利用には 3 つの制約があり、いずれも `Pure::Wire` の内側に閉じ込めて吸収する (詳細は 4.1):

1. **Ractor 互換性が未確認**: `resolv` はモジュールレベル状態を持ち内部で thread を使う。Ractor 内で `decode`/`encode` が動くかは Phase 0 のスパイク対象
2. **DNSSEC RR 非対応**: `Resolv::DNS::Resource` に DNSKEY/RRSIG/NSEC/NSEC3/DS が無い。Phase 4 ではこれらを自前で実装して補完する
3. **EDNS0/OPT が弱い**: modern resolver に必須の OPT レコード処理は自前で補完する

これらの制約が深刻化した場合のフォールバックは「`Pure::Wire` の内部実装を自前 codec に差し替える」こと。表現 (frozen な `Message` struct) はプロジェクトが所有し続けるので、差し替えは `Pure::Wire` モジュールの内側で完結する。

---

## 3. 全体アーキテクチャ

### 3.1 レイヤ構成

```
┌──────────────────────────────────────────────────────┐
│                  Application                         │
│            (Server, Config loader, CLI)              │
└────────────────────┬─────────────────────────────────┘
                     │
       ┌─────────────┴─────────────┐
       ▼                           ▼
┌────────────────┐         ┌──────────────────┐
│  FiberEngine   │         │   RactorEngine   │   ← 並行性モデル層
└────────┬───────┘         └─────────┬────────┘
         │                           │
         └─────────────┬─────────────┘
                       ▼
┌──────────────────────────────────────────────────────┐
│                Resolver::Pure                        │   ← 純粋ロジック層
│                                                      │
│  Wire codec | Iterative SM | Policy | DNSSEC | ...  │
└──────────────────────────────────────────────────────┘
```

### 3.2 リポジトリレイアウト

```
lib/
  carbuncle.rb                  # トップレベルのローダ (既存)
  carbuncle/
    version.rb                  # 既存
    resolver/
      pure/                     # 純粋層 (engine 非依存)
        wire/
          codec.rb              # Resolv::DNS::Message のラップ + bytes ⇄ Message
          message.rb            # プロジェクト所有の Message struct (Data.define)
          edns.rb               # OPT レコード / EDNS0 (resolv が弱いので自前)
          dnssec_rr.rb          # DNSKEY/RRSIG/NSEC/NSEC3/DS (resolv 非対応、Phase 4)
        iterative/
          state_machine.rb      # 状態機械
          delegation.rb
        policy/
          matcher.rb            # denylist 判定 (pure function)
          loader.rb             # リストパース (pure)
        dnssec/
          validator.rb          # 検証ロジック
          chain.rb
        cache/
          entry.rb              # データ構造のみ
          lru.rb
      engines/
        base.rb                 # 共通インターフェース (start, stop, stats)
        fiber/
          engine.rb
          listener.rb
          iterator.rb
          cache.rb              # 素の Hash + LRU
          policy_gate.rb
        ractor/
          engine.rb
          listener.rb
          iterator.rb
          cache_ractor.rb       # 中央キャッシュ Ractor
          policy_gate_ractor.rb
          validator_pool.rb
          supervisor.rb
      shared/
        config.rb               # 設定ロード
        telemetry.rb            # telemetry 書き込み (SQLite)
      control/                  # Web UI リポジトリ向けの公開境界
        ipc_server.rb           # Unix domain socket + JSON-RPC
        schema/                 # telemetry DB スキーマ定義 (バージョン付き)
        openapi.yaml            # 公開 API / IPC のスキーマ (コントラクト)
exe/
  carbuncle-resolver            # 起動スクリプト (gemspec の bindir = "exe")
test/
  pure/                         # 純粋層のテスト (engine 非依存)
  engines/
    conformance/                # 両 Engine + 同期ドライバで実行する E2E
    fiber/
    ractor/
  control/                      # コントラクトの後方互換性テスト
```

すべての Ruby モジュールは `Carbuncle` をトップレベルとする (`Carbuncle::Resolver::Pure::Wire` 等)。本書内の `Resolver::Pure::*` 表記は `Carbuncle::Resolver::Pure::*` の略記であり、コード上の正式名は `Carbuncle::` プレフィクスを付ける。

Web UI は **別リポジトリ** として切り出す (pi-hole が `pi-hole/pi-hole` と `pi-hole/web` を分けているのと同じ方針)。本リポジトリ (= resolver 本体) は Web UI が依存する **公開境界 (control plane)** のみを提供し、フロントエンドのコードは持たない。

```
carbuncle-web/                  # 別リポジトリ
  backend/                      # telemetry DB を読み、control plane を叩く薄い API サーバ
    api/
    ipc_client.rb
  frontend/                     # SPA (Vite + 任意のフレームワーク)
  spec/
    contract/                   # resolver 側 openapi.yaml に対する契約テスト
```

2 リポジトリの関係:

- **resolver リポジトリ**: DNS 解決、denylist、telemetry 書き込み、control plane (IPC) を持つ。`control/openapi.yaml` と `control/schema/` が Web UI に対して公開する唯一の契約。
- **`carbuncle-web` リポジトリ**: telemetry SQLite の読み出しと control plane への呼び出しを HTTP API に変換する backend + フロントエンド SPA。resolver のバージョンには直接依存せず、契約バージョンにのみ依存する。

---

## 4. 純粋層 (Resolver::Pure) の設計

### 4.1 Wire codec

`Pure::Wire` は副作用を持たない関数群として、bytes ⇄ プロジェクト所有の `Message` struct の変換を担う:

```ruby
module Resolver::Pure::Wire
  # bytes → Message struct (frozen, shareable)
  def self.decode(bytes) = ...

  # Message struct → bytes
  def self.encode(message) = ...
end
```

**内部実装は `Resolv::DNS::Message` を活用する**。基本的なメッセージ構造のパース、圧縮ポインタの展開/再構築、よくある RR 型 (A/AAAA/NS/CNAME/SOA/PTR/MX/TXT/SRV など) は標準添付の codec に任せ、`Pure::Wire` はその結果をプロジェクト所有の `Message` (`Data.define`、immutable、shareable) にマッピングする層に徹する。

```
bytes ──> Resolv::DNS::Message.decode ──> (mapping) ──> Message struct
Message struct ──> (mapping) ──> Resolv::DNS::Message#encode ──> bytes
```

**この構造を取る理由**:
- 圧縮ポインタ展開のような「正しく書けて当たり前・バグると地獄」の定型コードを自前で持たない (省力化)
- 表現 (`Message` struct) はプロジェクトが所有するので、Ractor 用の frozen/shareable 制約や `Data.define` ベースの設計を自由に保てる
- `Resolv::DNS::Message` が Ractor で動かない、あるいは機能不足だった場合、`Pure::Wire` の内側だけ自前 codec に差し替えれば済む。境界が `Pure::Wire` のモジュール境界と一致している

**`resolv` がカバーせず、`Pure::Wire` 側で自前実装して補完する部分**:
- **EDNS0 / OPT レコード**: buffer size negotiation、DNS Cookies (RFC 7873)、Extended DNS Errors (RFC 8914) 等。modern resolver に必須
- **DNSSEC RR 型**: DNSKEY/RRSIG/NSEC/NSEC3/DS。Phase 4 で `Pure::DNSSEC` と合わせて実装
- **0x20 case randomization**: spoofing 対策で query 名のケースをランダム化する。`Resolv::DNS::Message` の上ではなく、encode 後の bytes に対する後処理、あるいは Name の生成時に施す

`Message` は `Data.define` で immutable。`Resolv::DNS::Message` は mutable なので、`Pure::Wire` の境界で必ず frozen な表現に変換し、可変オブジェクトが純粋層やメッセージングに漏れないようにする。

**Message ツリーの粒度**: `Message` は header / question / answer / authority / additional / EDNS option を子に持ち、各 RR も型ごとに `Data.define` した frozen なノードで表す (`RR::A(name, ttl, addr)`、`RR::AAAA(...)`、`RR::DNSKEY(...)` など)。コード上はパターンマッチで取り出せる形にし、`Resolv::DNS::Resource` を境界の外に漏らさない。RR 型ごとのフィールド一覧と未知 RR 型の表現 (例: `RR::Unknown(type, rdlength, rdata)`) は Phase 0 実装 spec で確定する。

**0x20 case randomization の責務分担**: ランダム化のソースは effect (`[:random_bytes, n]`) として表現し、Iterator (Engine 側) が乱数を引いてクエリ名のケースを撹乱する。撹乱後の期待ケースは `State` に保持し、`Pure::Wire.decode` で復路の Question セクションを取り出してから `Pure::Iterative.apply_response` がケース一致を検証する (不一致なら off-path 偽造を疑い、応答を破棄)。`Pure` 自身は乱数を持たないが、「ケース一致を検証する責務」は `Pure` 側にあり、両 Engine で同一に効くことを保証する。

### 4.2 Iterative State Machine

再帰解決のロジックを「状態 + 状態遷移関数」として表現:

```ruby
module Resolver::Pure::Iterative
  State = Data.define(
    :qname, :qtype, :qclass,
    :current_ns_candidates,    # Array<NSCandidate>
    :tried_ns,
    :cname_chain,              # ループ検出用 + チェーン長カウンタ
    :minimization_progress,    # Integer (現在のラベル数)
    :pending_validation,
    :expected_case,            # 0x20 復路検証用に保持する qname のケース
    :depth,                    # 再帰深度カウンタ (ADR-006)
    :sidequery_budget          # 残予算 (ADR-006)
  )

  # 初期状態
  def self.initial(query, limits:) = ...

  # 次のアクションを返す (副作用なし)
  def self.next_action(state)
    # closed set。追加には ADR が必要 (本節末尾参照)
  end

  # レスポンスを受けて状態を更新 (副作用なし)
  def self.apply_response(state, response_bytes, source) = new_state
  def self.apply_cache_hit(state, entry) = new_state
  def self.apply_dnssec_result(state, result) = new_state
  def self.apply_random_bytes(state, bytes) = new_state
  def self.apply_clock(state, now) = new_state
end
```

#### Effect descriptor (closed set v0)

`next_action` が返すタプルの種類は以下に固定する。Engine 実装者はこの一覧だけを覆っていれば良い。**追加には ADR が必要**であり、無断追加は仕様違反として扱う。

| Effect | Engine が行うこと | 結果を返すフックメソッド |
|--------|------------------|--------------------------|
| `[:query_ns, ns_addr, packet_bytes]` | UDP/TCP で送信し応答 bytes を取得 | `apply_response(state, bytes, source)` |
| `[:cache_lookup, cache_key]` | キャッシュ参照 (hit/miss) | `apply_cache_hit(state, entry_or_nil)` |
| `[:need_dnssec, payload]` | Validator に検証を依頼 | `apply_dnssec_result(state, result)` |
| `[:random_bytes, n]` | 暗号論的乱数 n バイト (TxID / 0x20。source port 用の 2 byte は予約のみで未使用、ADR-059) | `apply_random_bytes(state, bytes)` |
| `[:now]` | 単調増加でない wall clock (秒精度で OK) | `apply_clock(state, time)` |
| `[:done, response_message]` | クライアントへ応答してループ終了 | (なし) |
| `[:fail, rcode_symbol]` | SERVFAIL/REFUSED 等の失敗応答を生成して終了 | (なし) |

Engine 側ループの典型形:

```ruby
state = Pure::Iterative.initial(query, limits: config.limits)
loop do
  case Pure::Iterative.next_action(state)
  in [:query_ns, addr, packet]
    response = engine_specific_send_recv(addr, packet)
    state = Pure::Iterative.apply_response(state, response, addr)
  in [:cache_lookup, key]
    entry = engine_specific_cache_get(key)
    state = Pure::Iterative.apply_cache_hit(state, entry)
  in [:need_dnssec, payload]
    result = engine_specific_validate(payload)
    state = Pure::Iterative.apply_dnssec_result(state, result)
  in [:random_bytes, n]
    state = Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(n))
  in [:now]
    state = Pure::Iterative.apply_clock(state, Time.now)
  in [:done, response]
    return response
  in [:fail, rcode]
    return fail_response(rcode)
  end
end
```

これで Engine がどう実装されようと、resolver の挙動は同じ。effect 集合を closed にする狙いは「片方の Engine だけが追加 effect を扱える」状態を構造的に作らないこと。

### 4.3 Policy Matcher

```ruby
module Resolver::Pure::Policy
  Snapshot = Data.define(:exact, :suffix_trie, :allow, :version, :block_mode)

  def self.load(sources, block_mode:) = Snapshot.new(...)   # frozen

  def self.match(snapshot, qname)
    # => :allow | :block_nxdomain | :block_null | :block_refused
  end
end
```

`Snapshot` は `Ractor.make_shareable` 通過可能な frozen 構造。FiberEngine では単に共有変数として、RactorEngine では Policy Gate Ractor が保持して参照を渡す。

**Precedence**: **Allowlist が常に blocklist より優先** (ADR-009)。`snapshot.allow` (exact / suffix) のいずれかに一致したら、blocklist 側の一致を無視して `:allow` を返す。これにより `*.example.com` を block しつつ `safe.example.com` を救う、というユースケースを設定の足し算で表現できる。

**Future-proofing (per-client policy)**: v0 では `Snapshot` は単一のグローバルポリシーだが、将来 (Phase 5 以降) の per-client policy / 複数 trust profile に備え、**`Snapshot` を呼ぶ前段に `client_id → Snapshot` の解決層を差し込めば既存 API を壊さず拡張できる** 構造に保つ。具体的には Engine 側で `policy_for(client_addr)` 相当のフックを挟む余地を残し、`Pure::Policy.match` のシグネチャはそのまま使えるようにする (snapshot を引数で受ける純粋関数のままにする)。

**block_mode**: グローバルに `nxdomain` / `null` / `refused` の 1 つを選ぶ。`null` は A 応答に `0.0.0.0`、AAAA 応答に `::` を返す (Question の qtype が A/AAAA でない場合は NODATA)。per-rule のオーバーライドは v0 では持たない (ADR を経て将来追加可)。

**サポートする入力リスト形式 (v0)**:
- **hosts 形式**: `0.0.0.0 example.com` 形式の各行から右側のホスト名を取り出す。`#` 以降はコメント
- **plain 形式**: 1 行 1 ドメイン。`#` 以降はコメント
- **AdBlock 形式 (サブセット)**: `||example.com^` をドメイン block ルール、`@@||example.com^` を allow ルール (除外) として認識する。それ以外の要素 (CSS セレクタ、element hiding、`$third-party` などのオプション、正規表現ルール) は無視してデバッグログに 1 行出す
- **`*.example.com`** (Phase 6 spec F-5): hosts / plain / allowlist のどれでも、AdBlock の `||example.com^` と同じサフィックス規則として読む (`example.com` 自身も含む)。`*` がラベルの先頭以外にある行 (`foo*.example.com` など) は捨てる
- **捨てた行の報告**: 非 ASCII の行 (Unicode 表記の IDN。クエリは Punycode で届くので一致しない) と不正な行は捨て、起動時と再読込のたびにソースごとの件数を `policy.lines_skipped` (warn、`{path:, non_ascii:, invalid:}`) で出す。起動時の読み込みはエンジンより先に `Config.build` の中で行うので、`exe/carbuncle-resolver` がエンジンと同じ水準のロガー (component `policy_loader`) を渡す。`set_config` の検証では渡さない。0 件なら出さない。IDNA 変換はしない

### 4.4 DNSSEC Validator

```ruby
module Resolver::Pure::DNSSEC
  def self.validate(rrset, rrsig, dnskey, trust_anchor)
    # => [:secure, ...] | [:bogus, reason] | [:insecure] | [:indeterminate]
  end

  def self.validate_nsec(...)
  def self.validate_nsec3(...)
end
```

`openssl` バインディングを内部で使う。これは「I/O ではない CPU bound」なので純粋層に置いてよい (時刻チェックなど一部は引数として渡す)。

**サポートする DNSKEY algorithm (v0)**: RFC 8624 の MUST / RECOMMENDED に限定する。

| algo number | algorithm | 扱い |
|-------------|-----------|------|
| 8 | RSA/SHA-256 | secure として検証 |
| 10 | RSA/SHA-512 | secure として検証 |
| 13 | ECDSA P-256/SHA-256 | secure として検証 |
| 14 | ECDSA P-384/SHA-384 | secure として検証 |
| 15 | Ed25519 | secure として検証 |
| 16 | Ed448 | secure として検証 |
| 上記以外 (例: 5, 7 = RSA/SHA-1) | — | **insecure 扱い** (検証せずに treat as unsigned)。「algorithm downgrade を許す」リスクは設計判断としてここで受け入れる |

**サポートする DS digest type (v0)**: 2 (SHA-256)、4 (SHA-384) のみ。それ以外の digest しか提供しないゾーンは insecure 扱い。

**Trust anchor のソース**: 設定 `dnssec.trust_anchor` で指定したファイルから DNSKEY または DS 形式で読み込む。**IANA root trust anchor の同梱はしない**。初期インストール手順 (`dns-root-data` パッケージ、または `unbound-anchor` 等で取得して配置する) はオペレーションドキュメントに記載する。RFC 5011 自動更新は Phase 4 で純粋層の状態機械だけを実装し、エンジンには未接続 (ADR-036 の 2026-11-02 訂正)。anchor は起動時に 1 度読むだけなので、root KSK のロールオーバーには anchor ファイルの更新 + 再起動で追従する。

> **Phase 4 で確定/実装済み** (ADR-033〜040、`docs/dnssec.md`): Validator は `Pure::DNSSEC.validate_rrset` (1 RRset × DNSKEY 集合)、orchestration は独立した `Pure::DNSSEC::Chain` 状態機械による解決後 top-down パス (ADR-033/034)。canonical RDATA は `Codec.canonical_rdata` (RFC 4034 §6.2 + RFC 6840 §5.1 訂正、ADR-037)。algo 8/10/13/14/15/16・DS digest 2/4、Ed448 は OpenSSL 未対応時 insecure フォールバック (ADR-035)。`dnssec.trust_anchor` 設定時のみ有効、RFC 5011 管理状態は `dnssec.managed_keys_path` に永続 (ADR-036。ただしエンジン未接続、同 ADR の 2026-11-02 訂正)。否認は NSEC/NSEC3 フル + aggressive NSEC (ADR-038)、EDE は DNSSEC 理由コードのみ (ADR-039)、CD/AD/DO は RFC 標準 (ADR-040)。

### 4.5 Cache データ構造

```ruby
module Resolver::Pure::Cache
  Key   = Data.define(:name_lc, :qtype, :qclass)   # name_lc は ASCII 小文字化済み
  Entry = Data.define(:owner, :type, :rdata, :ttl, :inserted_at, :dnssec_state, :rrsig)

  # LRU 操作は pure function として書く (locking は Engine の責任)
  class LRU
    def initialize(capacity) ... end
    def get(key) ... end
    def put(key, entry) ... end
    def evict_expired(now) ... end
  end
end
```

`Key` は frozen / hash 可能で `Ractor.make_shareable` 通過済み。名前は **case-insensitive 正規化** (RFC 4343) を `Pure::Wire` 側で済ませてから `Key` を組む。RFC 6840 の DO bit による cache 分割は DO ありなしで別エントリとし、`Key` には DO を含めず Entry 側で `dnssec_state` を持って区別する。

LRU 自体は単一スレッド前提の素朴な実装。並行アクセス制御は Engine 側で行う。

**Negative cache (NXDOMAIN / NODATA)**: positive と同一 LRU に同居させ、`Entry` 側で「negative であること」と参照 SOA を保持する (`Entry.negative_soa` フィールドを追加)。TTL は RFC 2308 に従い、応答 SOA の MINIMUM と SOA TTL の小さい方で頭打ち。最大値は §9.5 の Limits v0 (`negative_max_ttl`)。SOA の無い否定応答は TTL の根拠が無いのでキャッシュしない (RFC 2308 §5)。否定応答を確定するのは、問い合わせているゾーンカット以下で qname 以上の SOA が付いたときだけで、それ以外は次のサーバに聞き、どのサーバも確定させなければ SOA を外して返す (Phase 6 spec D-2)。

**DNSSEC 検証済みエントリの cache 方針**: `Pure::DNSSEC.validate` が **`secure` を返したものだけ cache に書く**。`bogus` / `indeterminate` は **キャッシュしない** (毎回再評価)、`insecure` は DNSSEC 不在ゾーンとして positive と同様に cache に書くが `dnssec_state = :insecure` を立てる。これにより、cache hit を返すときは「secure か、明示的に insecure か」のいずれかであることが保証される。

**Worker-local cache (RactorEngine 2 層構造) の整合性**: 中央 Cache Ractor が新エントリを `put` するたびに、**全 Iterator Ractor に flush 通知 (該当 key の特定ではなくローカル LRU 全消し) をブロードキャスト** する。簡易だが正しい。invalidation のメッセージ量が問題になったら per-key broadcast に切り替えるかを Phase 1 計測で判断する。

---

## 5. Engine 共通インターフェース

### 5.1 Base クラス

```ruby
class Resolver::Engines::Base
  def initialize(config) = ...
  def start = raise NotImplementedError
  def stop = raise NotImplementedError
  def stats = raise NotImplementedError   # Hash, 即時スナップショット
  def reload_policy = raise NotImplementedError
  def flush_cache = raise NotImplementedError
end
```

CLI と Control Plane Ractor/fiber はこの最小インターフェースのみに依存する。Web UI (別リポジトリ) はこのクラスを直接は触らず、Control Plane の IPC 越しに `reload_policy` / `flush_cache` / `stats` などを呼ぶ。

**呼び出しの同期性**: `start` / `stop` は完了まで同期 (ライフサイクル境界として直交させる)。`reload_policy` / `flush_cache` / `set_config` は **すべて fire-and-forget** で、受付の検証だけ同期に行い、適用そのものは非同期で進める。Control Plane IPC の戻り値は受付の成否のみで、適用完了は次回以降の `stats` (もしくは telemetry イベント) で確認する。これにより Ractor 間メッセージングと素直に整合する。

**stats の返却スキーマ**: 即時スナップショットを Hash で返す事実だけ確定。具体的なキー集合・ネスト構造は Phase 2 spec と `control/openapi.yaml` で確定する。

**Engine 切替時の同一性保証**: 両 Engine に対する **conformance テストケースの Pass/Fail が一致すること** をもって等価とみなす。telemetry に書き出される `decision` / `cache` / `dnssec_state` 値の同一性や、内部ログ・メトリクスの粒度は保証範囲外。「wire 上の応答とユーザ可視な rcode/AD bit が同じ」が等価性の定義。

### 5.2 Engine が提供すべきオペレーション

純粋層が要求する effect を Engine がどう実現するかの責務分担:

| Effect | FiberEngine | RactorEngine |
|--------|-------------|--------------|
| UDP/TCP send/recv | `Async::IO::Socket` (fiber-scheduler) | 各 Iterator Ractor の自前 socket |
| Cache get/put | 直接 Hash アクセス | Cache Ractor へメッセージ送信 |
| Policy match | 直接関数呼び出し | Policy Gate Ractor へメッセージ送信 (or shareable snapshot を全 worker に配布して直接マッチ) |
| DNSSEC validate | 同期関数呼び出し | Validator Pool Ractor へ依頼 |
| Random bytes | `SecureRandom.bytes` 直接呼び出し | 同じ (Ractor 内で `SecureRandom` 利用可) |
| Clock | `Process.clock_gettime` 直接 | 同じ |
| Telemetry emit | バッファに追加、別 fiber で flush | Telemetry Ractor へ非同期送信 |

### 5.3 同一クエリの coalescing

両 Engine とも、**同一 `Cache::Key` の解決が in-flight である間に来た新クエリは、新規に iterative resolution を始めず、既存の解決完了を待つ** 設計とする (cache stampede 対策、Unbound/Knot 相当)。Pure 層は in-flight を関知せず、Engine 側で「Key → 待機キュー」の table を持つ:

- 新クエリ到着 → cache miss → in-flight table を引く
  - **既存エントリあり**: 待機キューに自分の応答チャネル (correlation_id / fiber) を積み、ブロック
  - **なし**: in-flight table に空キューを作って iterative を起動
- iterative 完了 → cache に put → 待機キューを drain して全クライアントに同一応答を返す → in-flight table から削除

FiberEngine では `Async::Condition` で待機キューを実装、RactorEngine では Cache Ractor が in-flight table も持って `[:resolve_or_wait, key, correlation_id]` メッセージで一元管理。挙動の一致 (conformance) は「同一 key への同時 N 本のクエリで upstream への iterative は **1 本だけ** 発生する」というテストで両 Engine に課す。

---

## 6. FiberEngine の設計

### 6.1 全体構造

単一プロセス、単一スレッド、`Fiber.scheduler` ベースで多数の fiber を動かす。

```
Process (1 thread, fiber scheduler)
├─ Listener fibers (UDP × 1, TCP × 1)
├─ Resolver fibers (per query, on demand)
├─ Cache (single Hash + LRU, lock-free because single-threaded)
├─ Policy snapshot (single frozen reference)
├─ Telemetry buffer fiber (batch write to SQLite)
└─ Control Plane fiber (Unix domain socket, JSON-RPC)
```

Web UI は別リポジトリ・別プロセスなので、この図には現れない。Control Plane fiber が `carbuncle-web` の backend からの接続を受ける唯一の窓口。

### 6.2 並行性プリミティブ

> **Phase 3 事実訂正 (ADR-028)**: 下記の `Async::IO::Socket` と §6.3 擬似コードは旧 `async-io` gem の API。実装 (Phase 3) では **素の Ruby socket を `Fiber.scheduler` 配下でそのまま使い** (`recvfrom` / `IO#wait_readable` / `accept` が透過的に yield する)、`Async::IO` は使わない。正は Phase 3 spec §6.1 と `lib/carbuncle/resolver/engines/fiber/*`。

- ベースライブラリ: `async` gem (`Fiber.scheduler` 実装)
- I/O: 素の `UDPSocket` / `TCPServer` (scheduler が yield。旧 `Async::IO::Socket` は不使用)
- 待ち合わせ: `Async::Condition`

### 6.3 1 クエリのフロー

```ruby
class FiberEngine::Listener
  def run
    Async do |task|
      loop do
        packet, from = @socket.recvfrom(4096)
        task.async { handle_query(packet, from) }
      end
    end
  end

  def handle_query(packet, from)
    query = Pure::Wire.decode(packet)
    decision = Pure::Policy.match(@policy_snapshot, query.qname)
    return send_blocked(query, decision, from) if decision != :allow

    entry = @cache.get(query.cache_key)
    response = entry ? build_response(query, entry) : iterate(query)

    @socket.send(Pure::Wire.encode(response), 0, from)
    @telemetry.emit(...)
  end

  def iterate(query)
    state = Pure::Iterative.initial(query, limits: @config.limits)
    loop do
      case Pure::Iterative.next_action(state)
      in [:query_ns, addr, packet]
        response = @upstream_pool.send_recv(addr, packet)  # async fiber
        state = Pure::Iterative.apply_response(state, response, addr)
      # ... 他の effect
      in [:done, response]
        @cache.put(...)
        return response
      end
    end
  end
end
```

### 6.4 メリット

- Lock 不要、共有データ構造が単純な Hash で済む
- デバッグ時のスタックトレースが追いやすい (Ractor のメッセージ往復より)
- 実装が単純で開発速度が出る (Phase 3 で短期間に仕上げられる)
- RactorEngine の挙動を検証する 2 つ目の独立実装になる (同期リファレンスドライバと合わせて conformance を 3 重化できる)
- 「コンポーネント = Ractor」の分離が不要、コンポーネントは単なるオブジェクト

### 6.5 デメリット / 制約

- 単一コアしか使えない (DNSSEC 検証が増えると CPU 飽和の可能性)
- 真の並列性が必要な場合に頭打ち
- 1 つの fiber がブロックすると全体が止まる (CPU heavy な処理は要注意)

### 6.6 対策

DNSSEC 検証が CPU bottle になる場合の段階的対策:

1. 検証結果のキャッシュ (aggressive)
2. RFC 8198 aggressive NSEC で問い合わせ自体を減らす
3. それでも足りないなら本番は RactorEngine に切り替え

---

## 7. RactorEngine の設計

### 7.1 コンポーネント図

```
┌──────────────┐   ┌──────────────┐
│ UDP Listener │   │ TCP Listener │   (SO_REUSEPORT で N 個)
│   Ractor×N   │   │   Ractor×N   │
└──────┬───────┘   └──────┬───────┘
       └──────┬───────────┘
              ▼
      ┌───────────────┐
      │  Policy Gate  │  Ractor (denylist 判定)
      └───────┬───────┘
              ▼
      ┌───────────────┐
      │  Cache Lookup │  Ractor (中央キャッシュ管理)
      └───────┬───────┘
              ▼ (miss 時)
      ┌───────────────┐
      │ Iterator Pool │  Ractor×M (再帰解決)
      └───────┬───────┘
              ▼ (DNSSEC 検証時)
      ┌───────────────┐
      │ Validator Pool│  Ractor×K (CPU bound)
      └───────────────┘

┌─────────────────┐    ┌────────────────────┐
│ Telemetry Ractor│    │ Control Plane Ractor│  (Unix socket, JSON-RPC)
└────────┬────────┘    └────────────────────┘
         ▼                       ▲
      SQLite (WAL モード)         │
         ▲                       │
         └───────────────────────┘
   ┌─────────────────────────────────────┐
   │  別リポジトリ・別プロセス:           │
   │  carbuncle-web backend              │
   │   - SQLite を読んで集計              │
   │   - Control Plane Ractor を IPC で叩く│
   └─────────────────────────────────────┘
```

Web UI は別リポジトリ・別プロセス。RactorEngine が公開するのは Control Plane Ractor (IPC) と telemetry SQLite だけ。

### 7.2 Listener Ractor

- `SO_REUSEPORT` で CPU コア数ぶん起動 (Linux)
- 受信 → 純粋層で decode → `Query` 構造体生成 → Policy Gate に送信
- 応答受信用の correlation ID を管理し、戻り値を待つ
- レスポンスを encode して送信

```ruby
Query = Data.define(
  :txid, :qname, :qtype, :qclass, :flags,
  :edns_opts, :client_addr, :transport, :recv_at,
  :listener_id, :correlation_id
)
```

### 7.3 Policy Gate Ractor

Denylist の owner。`Pure::Policy::Snapshot` を保持して `match` を呼ぶだけのシンプルな Ractor。リロードは新 snapshot を別 Ractor で作って参照差し替え。

**代替案**: snapshot は frozen なので全 Listener/Iterator に shareable として配り、各自で直接 match させる方が速い。Gate Ractor を介す意味は「単一の更新ポイントを持つ」ことだけ。**両方の実装を試す**。

### 7.4 Cache Ractor + Worker Local

#### 2 層構造

- 各 Iterator Ractor が小さな LRU をローカル保持 (ホットエントリ用)
- 中央 Cache Ractor がフル LRU を保持
- ローカル miss → 中央へ問い合わせ
- 中央の更新時はブロードキャストで invalidation を流す (簡易実装は全 worker flush)

#### キャッシュエントリ

純粋層の `Pure::Cache::Entry` をそのまま使う。`Data.define` で immutable、shareable。

#### Negative cache

SOA の MINIMUM (RFC 2308) を上限に別領域で保持。

### 7.5 Iterator Ractor Pool

- Pool サイズは CPU コア数の 2-4 倍
- 各 Iterator が upstream 用 socket を所有
- 状態機械は `Pure::Iterative` を使う
- effect の実行 (NS への問い合わせ) のみ Ractor 内で行う
- Validator が必要な場合は Validator Pool に依頼

```ruby
# Ractor 内
state = Pure::Iterative.initial(query, limits: LIMITS_V0)
loop do
  case Pure::Iterative.next_action(state)
  in [:query_ns, addr, packet]
    response = send_recv_with_timeout(addr, packet)
    state = Pure::Iterative.apply_response(state, response, addr)
  in [:need_dnssec, payload]
    Ractor.send(@validator_pool, [payload, Ractor.current])
    result = Ractor.receive
    state = Pure::Iterative.apply_dnssec_result(state, result)
  in [:done, response]
    Ractor.send(@cache_ractor, [:put, ...])
    return response
  end
end
```

### 7.6 Validator Ractor Pool

- CPU bound、コア数ぶん起動
- `Pure::DNSSEC.validate` を呼ぶだけ
- 結果を返却

`OpenSSL::PKey` の Ractor 互換性は **Phase 4 着手前にスパイクで検証する**。動かなければ FFI で薄く包む手段あり。

### 7.7 Telemetry Ractor

- 全 Ractor からイベントを非同期受信
- SQLite (WAL モード) にバッチ書き込み

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = -64000;
PRAGMA mmap_size = 268435456;
```

- 100 件または 1 秒のいずれか早い方でバッチコミット
- 日次パーティション (`queries_YYYYMMDD`)、retention 超過分は DROP

### 7.8 Control Plane Ractor

- Unix domain socket を listen し、`carbuncle-web` の backend からの JSON-RPC を受ける
- `reload_policy` / `flush_cache` / `stats` / `get_config` / `set_config` / `engine_info` を処理
- `reload_policy` は Policy Gate に新 snapshot を作らせ、`flush_cache` は Cache Ractor に flush を送る、といった形で他 Ractor へメッセージを中継する
- リッチな問い合わせ (時系列、ログ検索) はここに載せない。Web UI backend が telemetry SQLite を直接読む
- 契約は `control/openapi.yaml`。実装との一致は `test/control/` で検証

### 7.9 Supervisor

- 全 Ractor を監視
- 死んだら再生成
- メッセージプロトコル: `{:component_died, name, reason}`

### 7.10 Ractor 間メッセージプロトコル

```ruby
PolicyRequest   = Data.define(:query, :listener_id, :correlation_id)
ResolveRequest  = Data.define(:query, :listener_id, :correlation_id)
IterateRequest  = Data.define(:query, :listener_id, :correlation_id, :cached_delegation)
ValidateRequest = Data.define(:rrset, :rrsig, :dnskey_chain, :requester_id)
TelemetryEvent  = Data.define(:event)
ResolveReply    = Data.define(:listener_id, :correlation_id, :response_bytes)
```

Ractor 参照は直接渡せないので、`listener_id` + `correlation_id` の組で応答先を表す。各 Listener Ractor は応答待ち table を持ち、correlation ID で照合。

**Ruby 4.0.4 Ractor API の制約**: 現行 Ractor は `receive(timeout:)` と `select(..., timeout:)` をサポートせず、タイマー系処理は **Thread + Queue + socket close フォールバック** で代替する (詳細は ADR-022)。Policy Gate Ractor の周期 fetch、Listener / Iterator の stop シグナル受信は本書のメッセージプロトコルでは表現せず、Ractor 内 Thread が timer tick メッセージを post する形 / socket close で IOError を誘発する形で実装する。

---

## 8. 周辺コンポーネント: 設定 / Telemetry / Control Plane / Web UI

設定と Telemetry は resolver リポジトリ内の Engine 非依存コンポーネント。Web UI は **別リポジトリ** に切り出し、両者は Control Plane (IPC) と Telemetry DB スキーマという 2 つの契約だけで結合する。

### 8.1 設定 (resolver リポジトリ)

YAML で起動時にロード。本書では **トップレベルセクションとその責務** までを契約として規定し、各セクション配下のキー定義・型・デフォルト値は Phase 1/2 の実装 spec で確定する。

| セクション | 責務 |
|------------|------|
| `engine` | 起動する Engine 種別 (`ractor` / `fiber`) |
| `listen` | バインドする UDP/TCP のアドレスとポート、Listener 並列度 |
| `upstream` | iterative / forwarding モード、forwarder 一覧 |
| `cache` | サイズ・TTL の上限、worker-local キャッシュ設定 (Ractor 専用) |
| `dnssec` | enabled、trust anchor のパス |
| `policy` | blocklist 取得元、allowlist ファイル、`block_mode` (NXDOMAIN/null/REFUSED) |
| `control` | Control Plane IPC socket のパス、認証 token |
| `telemetry` | telemetry DB パス、retention 日数 |
| `limits` | §9.5 Limits v0 を上書きしたい場合の値。省略時は v0 |
| `logging` | ログ出力先、レベル、形式 (§9.x ログ設計) |
| `local_zones` | RFC 6303 のローカル応答ゾーン (`rfc6303` で全体 on/off、`disable` でゾーン単位の除外)。ADR-060 |

**hot-reload 範囲**: `policy` / `logging` / `telemetry.retention_days` のみ Control Plane 経由で hot reload 可。それ以外 (`engine` / `listen` / `cache` サイズ / `dnssec.enabled` / `upstream` の構造変更 / Ractor pool 数) は restart-only とし、`set_config` は受付時に弾く。

**検証**: 起動時に YAML を JSON Schema (相当の Ruby スキーマ) で検証し、不正値ならエラー詳細を stderr に出して非ゼロ exit。Control Plane の `set_config` は **同一スキーマを再利用** して検証し、IPC 側で不正値を受け取って resolver がクラッシュする事故を構造的に防ぐ。スキーマは `control/openapi.yaml` (もしくは関連 schema ファイル) に集約。

参考のための YAML サンプル:

```yaml
engine: ractor              # or "fiber"

listen:
  udp: ["0.0.0.0:53", "[::]:53"]
  tcp: ["0.0.0.0:53", "[::]:53"]
  # ractor 専用
  workers_per_listener: 4

upstream:
  mode: iterative           # or "forwarding"
  forwarders: []
  adot:                     # RFC 9539 opportunistic DoT to authoritatives (ADR-061)
    enabled: false          # fiber + iterative only; otherwise a startup error
    state_path: /var/lib/carbuncle/adot-state.json   # optional (ADR-064)

cache:
  max_entries: 100000
  # ractor 専用
  worker_local_size: 1000
  negative_max_ttl: 3600

dnssec:
  enabled: true
  trust_anchor: /etc/unbound/root.key

policy:
  blocklists:
    - https://someonewhocares.org/hosts/zero/hosts
    - https://adaway.org/hosts.txt
  allowlist_file: /etc/resolver/allow.txt
  block_mode: nxdomain
  refresh_interval: 86400        # 秒。HTTP 取得の周期
  cache_dir: /var/lib/resolver/blocklists

control:
  # Web UI リポジトリの backend が接続する IPC ソケット
  ipc_socket: /run/resolver/control.sock
  token_file: /run/resolver/control.token

telemetry:
  db_path: /var/lib/resolver/stats.db
  retention_days: 30
```

Engine 固有設定は対応する Engine のみが参照し、もう一方は無視。`web_ui` セクションは resolver リポジトリの設定からは消える (Web UI リポジトリが自前の設定を持つ)。

### 8.2 Telemetry (resolver リポジトリ)

SQLite ファイルへの書き込みは resolver 側。読み出しは Web UI リポジトリの backend が行う。**このスキーマは 2 リポジトリ間の契約**なので、`control/schema/` でバージョン管理し、破壊的変更はマイグレーション付きで行う。スキーマのバージョン番号は **§8.5 の `contract_version` と 1 対 1 で連動** させ、DB schema と IPC スキーマを一体の契約として扱う (Web UI は数値を 1 つ見るだけで互換判定できる)。

```sql
-- contract_version: 1
CREATE TABLE queries_YYYYMMDD (
  ts INTEGER NOT NULL,        -- epoch ms
  client TEXT NOT NULL,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  decision TEXT NOT NULL,     -- enum (下表)
  upstream TEXT,
  cache TEXT NOT NULL,        -- enum (下表)
  latency_ms REAL NOT NULL,
  dnssec_state TEXT,          -- enum (下表)
  rcode INTEGER NOT NULL
);

CREATE TABLE stats_hourly (
  hour INTEGER PRIMARY KEY,
  total INTEGER, blocked INTEGER, cached INTEGER,
  avg_latency_ms REAL, p99_latency_ms REAL
);

CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
-- meta に contract_version を入れ、Web UI 側が起動時に互換性チェック
```

**列挙値 (contract v1)**: Web UI 含む外部はこの列挙だけを覆えばよい。追加時は contract_version を上げる。

| 列 | 値 | 意味 |
|----|-----|------|
| `decision` | `allow` | 通常解決 |
| `decision` | `block_nxdomain` | denylist 一致 → NXDOMAIN |
| `decision` | `block_null` | denylist 一致 → 0.0.0.0 / :: |
| `decision` | `block_refused` | denylist 一致 → REFUSED |
| `decision` | `rate_limited` | per-client レート超過で REFUSED |
| `decision` | `refused` | 上記以外の REFUSED (許可外クライアント等) |
| `cache` | `hit` | positive/negative cache から応答 |
| `cache` | `miss` | iterative resolution を実施 |
| `cache` | `stale` | TTL 切れだが暫定で返した (将来的な serve-stale 用、v1 では未使用) |
| `cache` | `coalesced` | §5.3 の in-flight 待ち合わせから応答を共有 |
| `dnssec_state` | `secure` | DNSSEC 検証成功 |
| `dnssec_state` | `insecure` | 該当ゾーンに DNSSEC なし (chain of trust 上は OK) |
| `dnssec_state` | `bogus` | 検証失敗、SERVFAIL を返した |
| `dnssec_state` | `indeterminate` | 検証可否を判定できない (DNSSEC 無効化時を含む) |

**stats_hourly の集計主体**: resolver 側の Telemetry Ractor / fiber が **1 時間ごとに `queries_*` をロールアップして書き込む**。Web UI backend は `stats_hourly` を読むだけで集計済みデータを得られる。直近 1 時間 (未確定) の値だけは on-the-fly 計算が必要になるが、それも resolver 側が provisional 行として上書きするか Web UI backend が独自集計するかは Phase 2 spec で決める。集計が重くなったら DuckDB の `sqlite_scanner` を Web UI リポジトリ側で使う案も残す。

**パーティション作成・retention 削除の責務**: 日次の `queries_YYYYMMDD` 作成と retention 超過分の DROP は Phase 2 spec で実装場所を確定する (Telemetry Ractor 内のジョブか、systemd timer による外部スクリプトか)。本書はスキーマ契約だけを規定する。

### 8.3 Control Plane — Web UI との公開境界

resolver リポジトリが公開するのは、状態変更を伴う操作のための **狭くて安定した IPC** のみ。Unix domain socket + JSON-RPC 2.0。

```
{"jsonrpc": "2.0", "method": "reload_policy",          "id": 1}
{"jsonrpc": "2.0", "method": "flush_cache",            "id": 2}
{"jsonrpc": "2.0", "method": "stats",                  "id": 3}   # 即時スナップショット (telemetry DB とは別)
{"jsonrpc": "2.0", "method": "get_config",             "id": 4}
{"jsonrpc": "2.0", "method": "set_config", "params": {...full config...}, "id": 5}
{"jsonrpc": "2.0", "method": "engine_info",            "id": 6}   # どの engine で動作中か / contract_version
```

- スキーマは `control/openapi.yaml` (JSON-RPC でも OpenAPI 風に記述) で定義し、これを契約の単一の正とする
- **認証**: socket のファイルパーミッション + token の二重防御。token は resolver 起動時に `SecureRandom` で生成し、設定の `control.token_file` で指定したパスに mode 0640 で書き出す。Web UI backend は同じファイルを読んで `Authorization: Bearer <token>` 相当をフレームに乗せる。LAN 内前提、Web UI backend 以外からは叩かれない設計
- **エラー形式**: JSON-RPC 2.0 のエラーオブジェクト `{jsonrpc, error: {code, message, data}, id}` 準拠。標準エラーコード (-32600〜-32603) に加え、アプリ固有コードは `-32001` 以下を Phase 2 で割り当てる
- **set_config の粒度**: 引数は **設定全体 (YAML をオブジェクト化した形)** を都度送る。部分更新はサポートしない。受付時に §8.1 と同じスキーマで検証し、hot-reload 不能フィールド (`engine` / `listen` / `cache.max_entries` 等) が現行値と異なる場合は受付を拒否
- このインターフェースは **意図的に小さく保つ**。リッチな問い合わせ (時系列、ログ検索など) は Web UI backend が telemetry DB を直接読んで実現し、IPC には載せない

### 8.3.1 Blocklist の取得とライフサイクル

> **Phase 3 実装状況 (ADR-032)**: 本節の **ローカルファイル再読込** (起動時 + `refresh_interval` ポーリング + Control Plane `reload_policy`) は Phase 3 で両 Engine に実配線済み (`Shared::PolicyRefresh`、失敗時は直近 snapshot 保持)。一方 **URL からの HTTP コンディショナル取得** (`ETag` / `If-None-Match` / `FetchCache`) と Config の URL ソース対応は **Phase 4+ に送り**、Phase 3 では未配線 (`Pure::Policy::Fetcher` / `FetchCache` は存在するが呼ばれない)。以下の記述は最終形を表し、HTTP 取得部分は後続フェーズで満たす。

- **取得タイミング**: resolver 起動時に 1 回、その後 `policy.refresh_interval` (デフォルト 24h) ごとに background fetch
- **永続化**: ダウンロードした生ファイルは `policy.cache_dir` に URL のハッシュをファイル名として保存。次回起動時はまずこのキャッシュから snapshot を構築 → ネットワーク取得は別途裏で走らせる (起動時に upstream 死んでいても resolver は動く)
- **HTTP コンディショナル取得**: `ETag` / `Last-Modified` をキャッシュ脇に保存し、`If-None-Match` / `If-Modified-Since` を付けて再取得。304 ならキャッシュ流用
- **取得失敗時**: 直近成功時のキャッシュ ファイルをそのまま使い続ける。リトライは指数バックオフで最大 1 時間間隔。失敗は warn ログ + telemetry イベント
- **適用**: 全リストの取得を待ち、`Pure::Policy.load` で新 `Snapshot` を作って参照差し替え (Phase 1 では all-or-nothing でアトミック更新)
- **Control Plane `reload_policy`**: 即時に再取得 + snapshot 構築をトリガ。fire-and-forget セマンティクス (§5.1) に合わせ、受付の戻り値は ack のみ

### 8.4 Web UI (別リポジトリ)

`carbuncle-web` として独立したリポジトリで開発する。pi-hole の `pi-hole/web` と同じ立ち位置。

**構成**:
- **backend**: telemetry SQLite を読み出し、Control Plane IPC を呼び出して、リッチな HTTP API に変換する薄い層。Ruby である必要すらない (resolver 本体と疎結合なので Go や Node でも可) が、契約テストを共有する都合で Ruby が無難
- **frontend**: Vite + 任意のフレームワークの SPA

**backend が提供する HTTP API** (これは Web UI リポジトリの所有物):

```
GET    /api/stats/summary           telemetry DB から集計
GET    /api/stats/timeline?range=1h telemetry DB から集計
GET    /api/queries?limit=100       telemetry DB から読み出し
GET    /api/blocklists              IPC: get_config
POST   /api/blocklists              IPC: set_config → reload_policy
DELETE /api/blocklists/:id          IPC: set_config → reload_policy
POST   /api/blocklists/reload       IPC: reload_policy
GET    /api/allowlist               IPC: get_config
POST   /api/allowlist               IPC: set_config → reload_policy
GET    /api/cache/stats             IPC: stats
POST   /api/cache/flush             IPC: flush_cache
GET    /api/config                  IPC: get_config
PUT    /api/config                  IPC: set_config
GET    /api/engine                  IPC: engine_info
```

**この分割の利点**:
- フロントエンドが通常の SPA プロジェクトとして独立した JS toolchain・リリースサイクル・コントリビュータを持てる
- resolver 本体のリリースと UI のリリースが疎結合 (契約バージョンが合っていればよい)
- Rack/Sinatra/Rails や Ractor 互換性の懸念が resolver 本体に一切入らない
- resolver 単体でもヘッドレス運用できる (UI は完全にオプショナル)
- resolver の再起動と独立して UI が生き続ける

**トレードオフ**:
- 契約 (IPC スキーマ + DB スキーマ) を明示的にバージョン管理・テストする必要がある
- 2 リポジトリ + 2 systemd unit で運用がやや複雑
- ローカル開発時に 2 リポジトリを並べて動かす手間 (docker compose で吸収)

### 8.5 リポジトリ間コントラクトとリリース調整

**契約となる成果物** (resolver リポジトリが所有、変更には慎重を期す):
1. `control/openapi.yaml` — Control Plane IPC のスキーマ
2. `control/schema/` — telemetry DB スキーマ (バージョン付き)

**バージョニング**:
- 契約に `contract_version` (整数) を持たせる。`engine_info` と telemetry `meta` テーブルの両方で公開
- **DB schema 版数と IPC 版数を分けず、`contract_version` の単一値で連動** させる。どちらか片方を破壊的に変えるときも contract_version を上げる
- Web UI backend は起動時に resolver の `contract_version` を確認し、非互換なら警告を出して degraded mode (読めるものだけ表示) で動く
- 破壊的変更は contract_version を上げ、resolver 側は 1 つ前のバージョンを最低 1 リリース分は併存サポート

**互換性マトリクス** (pi-hole 同様、README に明記):

| resolver | `carbuncle-web` | contract |
|----------|-----------------|----------|
| 0.3.x    | 0.3.x – 0.4.x   | v1       |
| 0.5.x    | 0.4.x – 0.6.x   | v1, v2   |

**契約テスト**:
- resolver リポジトリの `test/control/` で `openapi.yaml` と実装の一致を検証
- Web UI リポジトリの契約テスト側で、resolver の `openapi.yaml` (git submodule か published artifact として取得) に対するクライアント側の契約テスト
- CI で両者を突き合わせる仕組みを Phase 3 までに用意

**開発環境**:
- resolver リポジトリに docker compose を置き、resolver + `carbuncle-web` を一発で立ち上げられるようにする
- フロント開発時は Vite dev server から backend API に proxy、backend は実 resolver か mock IPC サーバに接続

---

## 9. 横断的な設計事項

### 9.1 エラーハンドリング

**FiberEngine**: 例外は fiber 内で捕捉。1 クエリの失敗は他に波及しないように `Async::Task` 単位で隔離。

**RactorEngine**: Ractor 内の例外は親 Ractor に伝播する。Supervisor が pool を監視して死んだ Ractor を再生成。

両 Engine 共通:
- Iterator 失敗 → SERVFAIL
- Validator が bogus → SERVFAIL
- タイムアウト → SERVFAIL
- 致命的エラー → ログ + プロセス終了 (systemd で再起動)

### 9.2 観測性

- `/metrics` で Prometheus 形式メトリクス
- 主要メトリクス: クエリ数 (decision 別)、レイテンシ histogram、キャッシュヒット率、upstream ごとの RTT、validator 結果別、**engine type ラベル**
- 既存の Mackerel / Grafana Cloud と連携可能

### 9.3 セキュリティ

DNS resolver は「攻撃者が内容を制御できる入力 (権威サーバの応答、クライアントのクエリ) を、信頼境界を越えて処理し続ける」という性質上、攻撃対象が広い。BIND の CVE 履歴を見ると、その大半は (a) リソース枯渇 / 到達可能な assertion による DoS、(b) メモリ安全性バグ、(c) キャッシュ汚染を許すプロトコルロジックの誤り、の 3 つに集約される。本節はこの 3 カテゴリを軸に、アーキテクチャ上の対策を整理する。

#### 9.3.1 脅威モデル

| 攻撃者 | できること | 主な脅威 |
|--------|-----------|---------|
| Off-path attacker | 自分のトラフィックは見えない。応答を偽造して注入を試みる | キャッシュ汚染、Kaminsky 型スプーフィング |
| On-path attacker | upstream 経路上で観測・改竄 | 応答改竄 (DNSSEC で完全性は守れる)、プライバシー漏洩 |
| 悪意ある権威サーバ | resolver からの問い合わせに細工した応答を返す | KeyTrap、water torture 増幅、解凍爆弾、CNAME ループ、巨大応答、bailiwick 外データ注入 |
| LAN 内の悪意ある / 侵害されたクライアント | resolver に大量・異常なクエリを送る | リソース枯渇、per-client DoS |
| 管理面を狙う攻撃者 | Control Plane ソケット / Web UI を狙う | 設定改竄、情報漏洩 |

「悪意ある権威サーバ」が最も厄介で、BIND の DoS 系 CVE の多くもここを起点とする。家庭内利用でも、広告ドメインやマルウェア配布ドメインの権威サーバは攻撃者の制御下にあると想定すべき。

#### 9.3.2 アーキテクチャがもたらすセキュリティ特性

このプロジェクトの設計は、いくつかの点で BIND 型の実装より構造的に有利になる。これは「おまけ」ではなく、セキュリティ上の主要な設計根拠として位置づける。

- **Ractor によるメモリ隔離**: コンポーネント間でメモリを共有しないため、ある Iterator Ractor がクラッシュ・破壊されても Cache Ractor や他の Iterator のメモリは無傷。BIND の典型的な DoS パターンである「細工パケットで `named` が assertion に到達してプロセスごと死ぬ」は、本設計では「1 つの Iterator Ractor が死に、Supervisor が再生成する」に縮小される。到達可能な assertion が **全体停止ではなく局所的な再起動** に留まる。
- **frozen / shareable 規律**: コンポーネント間で受け渡すデータは `Data.define` の immutable な値のみ。あるコンポーネントが別コンポーネントの保持データを書き換えて状態を壊す、という攻撃経路が型レベルで塞がれている。
- **純粋層が fuzzing 対象として理想的**: 「細工された入力 → 不正な状態遷移」という BIND バグの主要クラスは、まさに `Pure::Iterative` / `Pure::Wire` / `Pure::DNSSEC` が扱う領域。これらは I/O も ambient authority も持たない純粋関数・状態機械なので、ネットワークなしで網羅的に fuzzing できる。Phase 0 の同期リファレンスドライバはそのまま fuzzing harness になる (11.5 参照)。
- **resolver ロジックが engine 非依存**: bailiwick check、CNAME ループ検出、再帰深度制限といったセキュリティ上重要な判定は純粋層に一元化されるため、両 Engine で必ず同一に効く。Engine ごとに別実装すると「片方だけ制限が漏れる」事故が起きうるが、それを構造的に防ぐ。

#### 9.3.3 キャッシュ汚染・スプーフィング対策

7.5 で挙げた対策をセキュリティ要件として再掲・整理する。すべて純粋層または Iterator が担う。

- **TxID randomization** (`SecureRandom`)、**source port randomization** (クエリごとに未 bind の UDP socket を作り、ephemeral port の選択をカーネルに任せる。ADR-059)
- **応答の送信元照合**: 上流 UDP socket は NS の (address, port) に `connect()` し、それ以外からのデータグラムをカーネルで破棄する (ADR-059)
- **0x20 case randomization**: query 名のケースをランダム化し、off-path 攻撃者の推測難度を上げる
- **DNS Cookies** (RFC 7873): off-path スプーフィングへの追加防御。Phase 4
- **bailiwick check**: 応答に含まれる RR が、問い合わせたゾーンの権限範囲内かを純粋層で厳格に検証。範囲外データはキャッシュに入れない。これはキャッシュ汚染の主要防御線
- **DNSSEC validation**: 検証可能なゾーンについては署名検証が最終防御 (9.3.6)
- **QNAME minimization** (RFC 9156): 中間の権威サーバに完全な QNAME を見せないことで、漏洩と攻撃面の両方を減らす
- **negative cache poisoning 対策**: NXDOMAIN/NODATA 応答も SOA の bailiwick を検証してからキャッシュ

#### 9.3.4 リソース枯渇 / DoS 対策

BIND CVE の最大カテゴリ。**すべての「上限」を純粋層で強制する** (ADR-006)。Engine 側ではなく純粋層に置くことで、両 Engine が同一の制限を必ず継承する。`Pure::Iterative` は上限超過時に `[:fail, :servfail]` を返す。

- **再帰深度の上限**: 委任チェーンを辿る深さに hard limit
- **CNAME / DNAME チェーン長の上限**: ループ検出に加え、長さ自体にも上限
- **sidequery 予算**: 1 つのクエリ解決のために発生する補助問い合わせ (NS アドレス解決など) の総数に上限。**water torture / random subdomain 攻撃** (`<random>.victim.com` を大量に投げて再帰を強制する) への主防御
- **応答サイズ・RR 数の上限**: 解凍爆弾や巨大応答への対策
- **per-client レートリミット**: クライアント IP 単位の token bucket (`qps` + `burst`)。bucket は固定間隔でリフィル、超過したクエリは即座に REFUSED で応答。デフォルトは §9.5 の Limits v0。IoT 機器などからの flood を抑制
- **fetch limit**: 同一ネームサーバ / 同一ゾーンに対する同時 in-flight クエリ数の上限
- **タイムアウトの 2 階層**: (a) **per-upstream timeout** — 個々の NS への問い合わせに上限、超過したら別 NS にフォールバック (b) **total resolve timeout** — クライアントへの最終応答までの上限、超過は SERVFAIL。検証単独のタイムアウトは設けず、検証コスト上限 (9.3.6) と total timeout の組み合わせで暴走を打ち切る。値は §9.5 の Limits v0
- **DNSSEC 検証コストの上限** (KeyTrap, CVE-2023-50387 対策): 9.3.6 に詳述
- **キャッシュのメモリ会計**: エントリ数上限 (設定済み) に加え、negative cache・NSAS など補助構造にも上限。「ghost domain」対策として失効 NS の扱いも明確化

Ractor 構成では、暴走した Iterator / Validator Ractor を Supervisor が kill できることが、上限超過に対する最後のセーフティネットになる。

#### 9.3.5 メモリ安全性と依存コードの攻撃面

- **Ruby であること自体が大きな防御**: BIND CVE の一角を占めるバッファオーバーフロー・use-after-free の類は、純粋な Ruby コードでは原理的に発生しにくい。hickory-dns が Rust で主張するのと同じ利点を、Ruby でも (GC 言語として) 享受する。
- **wire パースを `Resolv::DNS::Message` に委譲する効果**: 最も攻撃者入力に晒される wire codec を、枯れた標準添付ライブラリに委ねることで、自前パーサのバグ表面積を減らせる (ADR-005)。**ただし** `resolv` の CVE は本プロジェクトの CVE になる。Ruby 本体のセキュリティアドバイザリを継続追跡し、速やかに更新する運用が前提 (9.3.8)。
- **自前補完部分は自前の攻撃面**: `resolv` がカバーしない EDNS0/OPT・DNSSEC RR パースは自前実装であり、ここは fuzzing 必須 (11.5)。
- **C 拡張が memory-unsafe surface を再導入する**: `openssl`、`sqlite3`、そして Phase 5 の QUIC/nghttp3 関連は C 拡張であり、Ruby の安全性の外側。特に **DoH/DoQ (Phase 5) は TLS スタック・HTTP/2/3 状態機械という、それ自体が CVE 履歴の長いコンポーネント** を攻撃面に加える。Phase 5 着手時にこの攻撃面拡大を改めて評価する。
- **DoT (Phase 5、ADR-044〜048) の攻撃面評価 (再評価済み)**: DoT は OpenSSL の TLS レコード/ハンドシェイク層のみを追加し、HTTP/2/3・QUIC 状態機械を持たない — Phase 5 transport 中もっとも攻撃面が小さい。緩和: TLS≥1.2・renegotiation 無効化 (`Shared::Tls`)、上流は operator 設定のみで Strict 検証 + SPKI ピン、リスナの slow-handshake DoS は `dot_listener_handshake_timeout_ms` で打ち切り Fiber は per-connection fiber で accept ループを保護、`dot_max_concurrent_handshakes`/`dot_max_connections` で同時接続上限、上り pool は `dot_max_conns_per_upstream`/`dot_idle_timeout_ms`、フォワーディングは平文へ落とさず全滅で SERVFAIL。運用追跡は `docs/security-tracking.md`。DoH/DoQ は本評価の対象外 (採用時に再評価)。

#### 9.3.6 DNSSEC 検証の健全性

- **fail closed**: 検証が bogus なら必ず SERVFAIL を返し、検証失敗の応答をクライアントに渡さない。検証ロジックの誤り (bogus を secure と誤判定) は最悪のバグなので、`Pure::DNSSEC` は test vector ベースで網羅的にテストする。
- **検証コストの上限 (KeyTrap 対策)**: CVE-2023-50387 (KeyTrap) は、多数の鍵・署名・衝突を仕込んだゾーンで検証側の CPU を枯渇させる攻撃で、2024 年時点でほぼ全 resolver が影響を受けた。対策として `Pure::DNSSEC` 内で 3 種のカウンタを持ち、いずれかが上限を超えたら bogus 扱い (= SERVFAIL) で打ち切る:
  1. **署名検証回数**: 1 クエリの解決全体で実行する RRSIG 検証の累計
  2. **鍵試行回数**: 1 RRset の検証で試行する DNSKEY の数
  3. **NSEC3 反復回数**: NSEC3 ハッシュ計算の iterations 値
  値の初期値は §9.5 の Limits v0 に集約する。
- **Validator Pool による時間隔離**: RactorEngine では検証は Validator Ractor 上で動くため、検証が暴走しても Listener / Iterator はブロックされず、Supervisor が暴走 Validator を kill できる。CPU 枯渇攻撃の被害を 1 Ractor に閉じ込められる。
- **trust anchor の保護**: trust anchor ファイルは resolver 専用 UID のみ読み書き可能。RFC 5011 自動更新の検証も厳格に。

> **Phase 4 で実装済み** (ADR-034/040): 3 カウンタ (`dnssec_max_sig_verify`=32 / `dnssec_max_key_try`=4 / `nsec3_max_iterations`=150) を実際に消費し、超過で bogus 打ち切り (`test/fuzz/test_fuzz_dnssec.rb`)。Validator Pool は `[:validate_rrset]`→`[:secure]`/`[:bogus]` の実検証 Ractor に。fail closed (`bogus`→全クライアント SERVFAIL) + EDE は `Pure::DNSSEC::Response` / `EDE` で実装。

#### 9.3.7 管理面 (Control Plane / Web UI) の攻撃面

- resolver が外部に開くのは **DNS ポートと Control Plane の Unix domain socket のみ**。HTTP ポートは持たない (Web UI リポジトリの backend が持つ)。
- Control Plane ソケットはファイルパーミッション + token で保護し、Web UI backend 以外から叩かれない設計。`rndc` 型の管理チャネル脆弱性の表面積を、ローカルの Unix socket に限定する。
- Control Plane の JSON-RPC は入力を厳格にバリデーションする (`set_config` の値域チェックなど)。契約は `control/openapi.yaml` で定義され、契約テストで実装との一致を保証 (8.5)。
- Web UI が別リポジトリ・別プロセス・別 UID であることで、Web フロントエンドの脆弱性が resolver の権限に直結しない。

#### 9.3.8 権限・サンドボックス・更新ポリシー

- **最小権限**: 53 番 bind のため `CAP_NET_BIND_SERVICE` のみ付与し、それ以外は非 root の専用 UID (`carbuncle`) で実行する。unit の `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` と `NoNewPrivileges=yes` で、それ以外の capability は持てない。制御面は管理者が CLI から使うもので、Web UI 用の別 UID は置かない (ADR-074)。
- **bind 後も capability は落とさない (受容したリスク、Phase 6 spec R-43 / F-7)**: 当初は「bind 完了後に capability を drop する」としていたが、実装されていない。侵害されたプロセスは特権ポートに bind し直せる。落とすには、capability がスレッド単位であること (writer Thread や Ractor を起動する前にすべての bind を終える必要がある) と、DoH が `run` の中で async-http に bind させていることを解かなければならず、bind し直せるという残りの能力に対して重い。他の capability は上記のとおり無いので、受容する。
- **systemd によるサンドボックス**: `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`SystemCallFilter` で syscall を絞る、書き込み可能パスを telemetry DB とソケットのディレクトリのみに限定。Phase 2 で unit ファイルと合わせて整備。
- **unit の同梱**: systemd unit テンプレートは `deploy/systemd/carbuncle-resolver.service` として resolver リポジトリに同梱する。gem インストール時のセットアップは手動 (cp + `systemctl daemon-reload`)。後日 `carbuncle-resolver install-unit` サブコマンドの追加は ADR を経て検討。
- **更新ポリシー (BIND の教訓)**: BIND 運用の教訓の半分は「速やかにパッチを当てる体制が要る」こと。依存 (Ruby 本体、`resolv`、`openssl`、`sqlite3`、Phase 5 以降の QUIC 関連) のセキュリティアドバイザリを追跡し、更新手順を文書化する。設計済みの hot-swap 機構 (新旧バージョンを別 port で並走、9.4) は、無停止でのセキュリティ更新適用にそのまま使える。
- **fail open の自覚**: ルータの secondary DNS に public resolver を置く構成 (9.4) は、本 resolver が落ちたとき名前解決を継続させる「ネットワークレベルの fail open」。可用性と引き換えに「resolver を落とせば denylist を迂回できる」状態を許容しているという認識を持つ。厳格にしたい場合は secondary を置かない選択もある。

#### 9.3.9 プライバシー

- DNS query logging は機微情報。デフォルトで「ブロック判定された問い合わせのみ詳細記録」「allow されたものは集計のみ」とし、フル query log はオプトイン。
- telemetry DB は resolver 専用 UID のみアクセス可。retention 期間 (デフォルト 30 日) を超えたデータは削除。
- QNAME minimization により upstream への問い合わせ内容の露出を最小化。
- Phase 5 の DoT/DoQ upstream は、upstream 経路上の盗聴に対するクライアント側プライバシー対策でもある。
- iterative 解決では、権威サーバが 853 で DoT を受けていれば carbuncle → 権威の区間も暗号化する (RFC 9539、ADR-061)。証明書を検証しない opportunistic な方式なので、防げるのは受動的な盗聴だけで、ダウングレードと MITM は防げない。初回・失敗時・接続上限の枯渇時は Do53 で送るので、その割合は `adot_*` 列の暗号化率がそのまま示す (ADR-063)。
- ADoT は referral の glue、つまり攻撃者が選べる IP の 853 へ外向き接続を張る。状態表 (`adot_max_servers`) を溢れさせて失敗の記録を追い出せば同じ IP を再び probe させられるが、頻度は `adot_max_concurrent_probes` / `adot_probe_queue_max` で頭打ちで、同じ IP には既に Do53 が飛んでいる。増えるのは SYN と ClientHello だけで増幅にはならないので受容する (ADR-061)。

### 9.4 家庭内運用の SPOF 対策

- systemd unit で `Restart=on-failure`, `RestartSec=2s` (resolver と `carbuncle-web` backend で別々の unit)
- ルータの DHCP で配る DNS を `primary=自作, secondary=Cloudflare or Quad9` にしておく
- 新旧バージョン or 新旧 Engine を別 port で並走させ hot swap
- ヘルスチェック (自己問い合わせで応答を確認) して NG なら自殺 → systemd 再起動
- Web UI は別リポジトリ・別プロセスなので、`carbuncle-web` が落ちても DNS 解決には一切影響しない。逆も同様で、resolver の再起動中も UI は degraded mode で生存する

### 9.4.1 ログ設計

- **ロガー**: Ruby 標準の `Logger` をベースに、JSON 1 行出力するフォーマッタを自前定義 (`Carbuncle::Resolver::Shared::JsonLogger` 等)。Ractor 内でも `Logger#add` を直接呼ばず、Telemetry Ractor / fiber に投げる形にして書き出しは単一プロセスから
- **出力先**: stdout / stderr に出して **systemd-journald が拾う前提** (12-factor)。ファイル出力は持たない (必要なら journald → rsyslog → ファイルで運用側が処理)
- **レベル方針**: `DEBUG` は開発時のみ、`INFO` は起動・停止・reload・blocklist 取得結果、`WARN` は再試行 / 一時的な失敗、`ERROR` は致命的でないバグ・上限超過、`FATAL` は起動不能・即時 exit 相当
- **既定の DNS クエリログ**: §9.3.9 のプライバシー方針に従い、**ブロック判定されたクエリのみ詳細レコード** (qname / client / decision / rcode) をログに出す。`allow` されたクエリは telemetry の集計対象になるだけで、個別ログには出さない。フルクエリログは設定 `logging.query_log: full` でオプトイン
- **PII 取り扱い**: client IP は構造化フィールドにそのまま入れる (LAN 内利用前提)。OPT サブネット (ECS) を受け取った場合は記録しない (将来 ECS をサポートしたら ADR を起こす)
- **構造化フィールド**: 最低限 `ts` (ISO8601 UTC) / `level` / `component` (例 `iterator.ractor.3`) / `event` (例 `query.blocked`) / `payload`。`event` 名は dotted lowercase、`payload` 内のキーは snake_case で固定

### 9.4.2 ファイルシステムレイアウト (Linux, FHS 準拠)

| パス | 内容 | 所有者 / 権限 (推奨) |
|------|------|---------------------|
| `/etc/carbuncle/resolver.yaml` | 設定ファイル | `root:carbuncle`, 0640 |
| `/etc/carbuncle/allow.txt` | allowlist | `root:carbuncle`, 0644 |
| `/etc/carbuncle/root.key` | DNSSEC trust anchor | `carbuncle:carbuncle`, 0640 (RFC 5011 は未接続で、現状は読むだけ。Debian `dns-root-data` を使うなら `/usr/share/dns/root.key` を直接指す) |
| `/var/lib/carbuncle/stats.db` | telemetry SQLite (WAL ファイル含む) | `carbuncle:carbuncle`, 0640 |
| `/var/lib/carbuncle/blocklists/` | blocklist HTTP キャッシュ | `carbuncle:carbuncle`, 0750 |
| `/run/carbuncle/` | ランタイムディレクトリ (unit の `RuntimeDirectory=`) | `carbuncle:carbuncle`, 0750 |
| `/run/carbuncle/control.sock` | Control Plane IPC socket | `carbuncle:carbuncle`, 0660 |
| `/run/carbuncle/control.token` | IPC token (`control.token_file` を設定したときだけ。未設定なら認証しない、ADR-074) | `carbuncle:carbuncle`, 0640 |

これらは `/etc/carbuncle/resolver.yaml` で上書き可能。systemd unit の `ReadWritePaths=` / `RuntimeDirectory=` はこのパス前提で書く。

**サポート OS**: 公式サポートは **Linux のみ** (Ubuntu LTS / Debian stable を CI でカバー)。macOS は開発時の best-effort、`SO_REUSEPORT` の挙動差や systemd 不在は許容しない。FreeBSD などは Phase 5 以降に評価。

### 9.5 リソース上限の初期値 (Limits v0)

ADR-006 の方針に対応する具体値。**Unbound の既定値を出発点として流用** し、運用フィードバックで調整する。値は本書のバージョンに紐づく v0 であり、Phase 1 着手時の `Pure::Iterative.initial(query, limits:)` のデフォルトとしてコード化する。

| 上限 | 値 (v0) | 強制レイヤ | 出所・備考 |
|------|--------|-----------|------------|
| 再帰深度 (委任チェーン) | 30 hops | `Pure::Iterative` | Unbound の内部上限を参考 |
| CNAME / DNAME チェーン長 | 11 | `Pure::Iterative` | Unbound `max-cname-count` 既定値 |
| Sidequery 予算 (1 クエリの送出総数) | 32 | `Pure::Iterative` | Unbound `max-sent-count` 既定値 |
| Out-of-bailiwick target fetch | 12 | `Pure::Iterative` | Unbound `max-target-count` |
| Target-fetch policy (深さ別) | `3 2 1 0 0` | `Pure::Iterative` | Unbound `target-fetch-policy` 既定 |
| 応答メッセージ最大サイズ (UDP, EDNS なし) | 512 B | `Pure::Wire` | RFC 1035 |
| 応答メッセージ最大サイズ (UDP, EDNS あり) | 4096 B | `Pure::Wire` / EDNS | Unbound `edns-buffer-size` 既定 |
| 1 メッセージあたりの RR 総数 | 64 | (未使用) | 解凍爆弾対策として置いたが、どこからも読まれていない。クライアントへの UDP 応答はバイト数で切る (ADR-071)。既存の設定が読めるようキーは残す |
| Negative cache 最大 TTL | 3600 s | `Pure::Cache` | §8.1 で既出 |
| Positive cache 最大 TTL | 86400 s | `Pure::Cache` | Unbound `cache-max-ttl` 既定 |
| DNSSEC 署名検証回数 / 1 クエリ | 32 | `Pure::DNSSEC` | KeyTrap (CVE-2023-50387) 対策 |
| DNSSEC 鍵試行回数 / 1 RRset | 4 | `Pure::DNSSEC` | 同上 |
| NSEC3 反復回数 (上限) | 150 | `Pure::DNSSEC` | RFC 9276 (>100 で insecure 推奨だが暫定 150 を bogus 境界に) |
| Per-client レートリミット (qps) | 200 | Engine | token bucket。`burst` と組で運用 |
| Per-client レートリミット (burst) | 400 | Engine | 上記 bucket の容量 |
| 同一 NS への同時 in-flight | 4 | Engine | fetch limit。water torture 緩和 |
| Per-upstream タイムアウト | 1500 ms | Engine | 個々の NS への 1 回問い合わせ。失敗時は別 NS にフォールバック |
| Total resolve タイムアウト | 5000 ms | Engine | クライアントへの応答最終期限。超過は SERVFAIL |
| ADoT persistence / damping | 3 日 / 1 日 | Engine (Fiber) | RFC 9539 Table 1。成功・失敗を覚えておく期間 (ADR-061) |
| ADoT probe / 前景の接続タイムアウト | 4000 / 1500 ms | Engine (Fiber) | probe は RFC の 4 秒、前景は解決を待たせるので Do53 と同じ |
| ADoT 接続数 (サーバあたり / 総数) | 2 / 256 | Engine (Fiber) | サーバあたりは待つ、総数はアイドルを閉じるか Do53 |
| ADoT probe (同時 / 待ち行列) | 16 / 256 | Engine (Fiber) | 溢れた probe は捨てる |
| ADoT 状態表のエントリ数 | 10,000 | Engine (Fiber) | LRU。glue で埋められるメモリの上限 |

`Pure::Iterative` / `Pure::Wire` / `Pure::DNSSEC` の上限は **両 Engine で必ず同一に効く**。Engine 層の上限 (rate / fetch / timeout) は Engine の状態が必要なので Engine 側に置くが、設定値は両 Engine 共通の `limits` config から渡す。

これらの値は **Phase 1 で計測しながら調整可能** とし、変更時は本書の `LIMITS_V0` を `v1` に上げて履歴を残す。仕様変更扱い (contract_version とは別)。

---

## 10. 段階的実装プラン

### Phase 0: 基盤・純粋層・スパイク (3-4 週間)

- `Pure::Wire` (`Resolv::DNS::Message` をラップ、bytes ⇄ frozen `Message` struct のマッピング、golden test)
- `Pure::Iterative::StateMachine` (状態機械、効果記述子)。**再帰深度・CNAME チェーン長・sidequery 予算の上限を最初から `State` に組み込む** (ADR-006)
- `Pure::Policy::Matcher` (denylist 判定、pi-hole 互換リストパーサ)
- `Pure::Cache::LRU`
- **同期リファレンスドライバ**: 純粋層を素の単一スレッドループで駆動する最小実装 (Engine なし、Ractor なし、async なし)。`Pure::Iterative` をそのまま回して dig が通るところまで。これが以降の全 Phase で resolver ロジックのデバッグ環境兼 conformance の基準実装兼 fuzzing harness になる
- **fuzzing harness の骨組み**: 同期リファレンスドライバ経由で `Pure::Wire` / `Pure::Iterative` に細工入力を流す仕組みを用意 (11.5)
- **Ractor 互換性スパイク** (RactorEngine 着手前に必須): `Resolv::DNS::Message`、`OpenSSL::PKey` 系、`sqlite3` gem、`BasicSocket`、`Ractor.make_shareable` の制約を Ractor 内で検証。`Resolv::DNS::Message` が Ractor 内で動かない場合は `Pure::Wire` の内部を自前 codec に差し替える判断をここで下す。ダメな場合のフォールバック (FFI 包み、専用 thread 隔離) の目処を立てる
- 依存のセキュリティアドバイザリ追跡体制を決める (Ruby 本体・`resolv`・`openssl`・`sqlite3`)

**完了基準**: 純粋層のテストが揃い、同期リファレンスドライバで `dig @localhost example.com` が iterative resolution で通る。各種上限が効くことが fuzzing で確認できる。Ractor 互換性スパイクの結果が出揃い、特に `Pure::Wire` の内部実装方針 (`resolv` 流用 or 自前) が確定している。

### Phase 1: RactorEngine (4-5 週間)

最初の Engine。参照実装がない状態で Ractor の罠を踏み抜くフェーズなので、見積もりは厚めに取る。

- RactorEngine の Listener / Iterator / Cache / Policy Gate / Supervisor
- メッセージプロトコル確定 (correlation ID 方式の最終形)
- Ractor の罠を一通り潰す (gem 互換性、socket 取り扱い、shareable 制約)
- スプーフィング対策 (TxID/source port randomization、0x20、bailiwick check) を Iterator に組み込む
- per-client レートリミット・fetch limit を Engine 側に実装 (クエリ横断の上限、ADR-006)
- Supervisor による暴走 Ractor の kill (リソース枯渇への最後のセーフティネット)
- 同期リファレンスドライバと同じ conformance test を通し、差分比較で resolver ロジックのリグレッションを切り分ける

**完了基準**: RactorEngine が家のテスト機で動き、dig で iterative resolution が成功する。同期リファレンスドライバと挙動が一致する。

### Phase 2: Telemetry + Control Plane (1-2 週間)

- SQLite への telemetry 書き込み (resolver 側)
- Control Plane IPC サーバ (Unix domain socket + JSON-RPC)。入力バリデーションを厳格に
- `control/openapi.yaml` と `control/schema/` の初版を確定
- `carbuncle-web` リポジトリを作成し、backend + 最小ダッシュボードを実装
- docker compose で resolver + Web UI を並べて起動できるようにする
- systemd unit のサンドボックス設定 (`NoNewPrivileges`、`ProtectSystem=strict` 等)、専用 UID、capability drop を整備 (9.3.8)

**完了基準**: RactorEngine + `carbuncle-web` で家のネットワークに繋いで日常運用開始できる ← **最初の実用マイルストーン**

### Phase 3: FiberEngine (2-3 週間)

既に RactorEngine と同期ドライバで証明済みの純粋層に対する 2 つ目の Engine。実装が単純なので短期間で済む。

- FiberEngine + Iterator (`Pure::Iterative` を使用)
- `async` gem ベース、単一プロセス、Hash ベースキャッシュ
- denylist 判定統合、Control Plane fiber
- 同一 conformance test を両 Engine + 同期ドライバで通す
- 性能比較を実施

**完了基準**: 同一の機能セットで両 Engine が動作、QPS / レイテンシ / CPU 使用率を比較したレポートが書ける

### Phase 4: DNSSEC (3-4 週間)

- `Pure::DNSSEC::Validator` の実装 (両 Engine + 同期ドライバで共有)
- **検証コストの hard limit (KeyTrap / CVE-2023-50387 対策)** を `Pure::DNSSEC` に組み込む (9.3.6)
- `Pure::Wire` の DNSSEC RR パース補完 (DNSKEY/RRSIG/NSEC/NSEC3/DS)
- RactorEngine の Validator Pool (検証の時間隔離、暴走時は Supervisor が kill)
- FiberEngine では同期呼び出し
- Trust anchor の RFC 5011 自動更新
- NSEC/NSEC3、aggressive NSEC (RFC 8198)
- Extended DNS Errors (RFC 8914)
- KeyTrap 型細工ゾーンの fuzzing / 回帰テスト (11.5)

**完了基準**: `dnssec-failed.org` で SERVFAIL、`internetsociety.org` で AD bit が立つ。両 Engine で同一結果。KeyTrap 型入力で検証コスト上限が効く。

### Phase 5: モダン拡張 (任意、随時)

- DoT (RFC 7858) upstream
- DoH (RFC 8484) upstream
- DoQ (RFC 9250) upstream ← QUIC/HTTP3 ネタと地続き
- ローカルゾーン
- **per-client policy / 複数 trust profile** — §4.3 で示した future-proofing の延長として、client IP / サブネット / DHCP リース名で別 `Policy::Snapshot` を選べる仕組みを追加。実装着手時は ADR を起こす
- DNS Cookies、Padding (RFC 8467)

**セキュリティ上の注意**: DoT/DoH/DoQ は TLS スタック・HTTP/2/3 状態機械・QUIC スタックという、それ自体が CVE 履歴の長い (かつ多くが C 拡張の) コンポーネントを攻撃面に加える。Phase 5 着手時に 9.3.5 の観点で攻撃面拡大を改めて評価し、必要なら対応する transport を絞る。

**戦略判断**: Phase 4 までに「Ractor が production、Fiber が reference」役割が固まれば、Phase 5 は production engine (Ractor) のみに実装、Fiber Engine は機能凍結という選択もあり。

---

## 11. テスト戦略

### 11.1 純粋層のテスト

Engine 非依存。`test/pure/` 配下:

- wire codec の golden test (RFC 例 + 実トラフィック キャプチャ)
- 状態機械のステップ実行テスト
- policy matcher の境界ケース
- DNSSEC validator のチェーン検証 (test vector ベース)

### 11.2 Engine 個別テスト

`test/engines/fiber/`、`test/engines/ractor/`:

- Engine 起動 / 停止
- ホットリロード
- エラー時の挙動
- リソース管理 (socket、Ractor、Fiber がリークしないか)

### 11.3 Conformance テスト (両 Engine 共通)

`test/engines/conformance/` を両 Engine + 同期リファレンスドライバの 3 つで実行:

- ローカルで権威 DNS を立てた E2E。**規定実装は Knot DNS** (公式 docker イメージを `docker compose` で起動)。テスト fixture (ゾーンファイル、KSK/ZSK) は repo 同梱、Knot の自動署名機能を使って起動時に署名
- 故意に壊れた応答を返す test harness (Ruby 実装、純粋層を駆動)
- DNSSEC 正常系・異常系 (`dnssec-failed.org` 相当のゾーンも fixture で再現)
- denylist 判定の E2E

**等価性の定義**: 同一 conformance test ケースに対する **Pass/Fail 集合が両 Engine + 同期ドライバで完全一致** することを「同じ resolver」の指標とする (§5.1 参照)。

### 11.4 負荷試験

- **規定ツール**: `dnsperf` (UDP/TCP DNS)。Phase 5 で DoT/DoH/DoQ を追加するときに `flamethrower` を併用するか改めて評価
- 両 Engine + 同期ドライバで同じシナリオを流して QPS / 平均レイテンシ / p99 を計測
- 目標: 家庭内用途で 5000 qps を捌けて p99 < 50ms (キャッシュヒット時 < 1ms)
- CI には組み込まず、Phase 3 完了時の比較レポートと、その後の節目だけ手動実行

### 11.5 fuzzing / セキュリティテスト

「細工された入力 → 不正な状態」という DNS resolver の主要バグクラスを、純粋層が I/O を持たない性質を活かして集中的に攻める。

- **ツール**: Ruby ベースの fuzzer (`ruzzy` / `kisaten` 等) を Phase 1 着手時に評価し、1 つに絞って常時化。C 経由の AFL++ は当面不採用 (セットアップコストに見合わない)
- **wire codec の fuzzing**: `Pure::Wire.decode` にランダム・準正常な byte 列を流す。特に自前補完部分 (EDNS0/OPT、DNSSEC RR パース) を重点的に。crash・無限ループ・異常メモリ消費がないこと
- **状態機械の fuzzing**: `Pure::Iterative` に対し、`apply_response` へ細工された応答を与え続けるシナリオ fuzzing。再帰深度・CNAME チェーン・sidequery 予算の上限が必ず効くこと、bailiwick 外データが弾かれることを確認
- **DNSSEC 検証の fuzzing**: `Pure::DNSSEC` に KeyTrap 型の細工ゾーン (多数の鍵・署名・NSEC3 反復) を与え、検証コスト上限が効いて bogus 扱いになることを確認
- **悪意ある権威サーバのシミュレーション**: 11.3 の「故意に壊れた応答を返す test harness」を攻撃寄りに拡張 — water torture、解凍爆弾、巨大応答、CNAME ループ、ghost domain
- 同期リファレンスドライバを fuzzing harness として使う (Engine 非依存に純粋層を叩ける)
- 既知 CVE の再現テスト: 代表的な resolver CVE (Kaminsky、KeyTrap 等) を回帰テスト化し、対策が将来も効き続けることを保証

---

## 12. 主要な未決事項 / 検証が必要な項目

本書で確定した方針 (Engine 抽象・契約スキーマ・Limits v0 等) を **前提とした上で残る** 検証・実験事項。Phase 別 spec を起こす際の入力になる。

| 項目 | 内容 | タイミング | フォールバック |
|------|------|-----------|----------------|
| `Resolv::DNS::Message` の Ractor 互換性 | モジュールレベル状態・内部 thread を持つ `resolv` が Ractor 内で `decode`/`encode` できるか | Phase 0 でスパイク | `Pure::Wire` の内部を自前 codec に差し替え (ADR-005 既定) |
| `Resolv::DNS::Message` のカバレッジ | EDNS0/OPT・DNSSEC RR の非対応範囲を確定し、自前補完の量を見積もる | Phase 0 | 補完量が多すぎれば全面自前化 |
| OpenSSL の Ractor 互換性 | `OpenSSL::PKey::EC` / `Ed25519` 等が Ractor 内で動くか | Phase 0 でスパイク (RactorEngine 着手前) | FFI で薄く包む |
| SQLite gem の Ractor 互換性 | `sqlite3` gem が Ractor で使えるか (telemetry 書き込み) | Phase 0 でスパイク | 書き込みを専用 Ractor/thread に隔離 |
| socket + Ractor の制約 | `BasicSocket` の Ractor 内利用、`SO_REUSEPORT` の挙動 | Phase 0 でスパイク | Listener 構成の見直し (macOS fallback 含む) |
| Ractor 間メッセージング overhead | 1 クエリあたりの往復数と latency | Phase 1 完了時に計測 | shareable snapshot を多用、Gate を pass-through 化 |
| `Pure::Iterative` の effect 粒度 | closed set v0 (§4.2) で過不足が出ないか | Phase 0 で同期ドライバ実装中に検証 | ADR を起こして effect 追加 |
| `async` gem の安定性 | Fiber.scheduler ベースの大規模利用例 | Phase 3 着手時 | スケジューラ自作 |
| 契約テストの CI 連携 | 2 リポジトリ間で `openapi.yaml` をどう共有・突き合わせるか (submodule か published artifact か) | Phase 2 で整備 | 手動でのバージョン確認 |
| Limits v0 の妥当性 | §9.5 Limits v0 を実運用に晒したときに緩すぎ/厳しすぎが出ないか | Phase 1 で実機計測、v1 への昇格判断 | Unbound の値に揃え直す / 個別調整 |
| fuzzing ツール最終選定 | `ruzzy` / `kisaten` 等の候補から 1 つに絞る | Phase 1 着手時 | golden test + 手動の細工入力で代替 |
| `resolv` の CVE 追跡体制 | Ruby 本体のセキュリティアドバイザリの監視運用 | Phase 0 で運用を決める | 定期的な手動チェック |
| Telemetry partition 管理の実装場所 | 日次パーティション作成 / retention DROP を resolver 内 vs systemd timer | Phase 2 spec で確定 | どちらでも動くがシステム複雑度のトレードオフ |
| stats_hourly の provisional 行扱い | 直近 1 時間 (確定前) の値を resolver が provisional で書くか、UI 側で別途集計するか | Phase 2 spec で確定 | UI 側集計に倒す |
| Worker-local cache の per-key invalidation 化 | 全 flush の broadcast 量が問題になるか | Phase 1 計測 | per-key 化を ADR で導入 |
| Query coalescing の実装場所 | Cache Ractor 集約 vs Iterator 横断 table | Phase 1 着手時 | Cache Ractor 集約を既定 (§5.3) |

---

## 13. アーキテクチャ判断の根拠 (ADR 風)

### ADR-001: Engine 抽象を導入する

**背景**: 当初は Ractor 一本だったが、Fiber も含めて切り替え可能にする提案あり。

**決定**: 純粋層を切り出し、`RactorEngine` と `FiberEngine` の 2 つを実装する。

**根拠**:
- 純粋層の切り出しは Engine 切り替えがなくても良い設計 (テストしやすい、状態機械として表現できる)
- 同期リファレンスドライバを早期に動かせるので、resolver ロジックのデバッグと dogfooding を Engine 完成前に前倒しできる
- Ractor 起因のバグと resolver ロジック起因のバグを切り分けられる
- 「Ractor と Fiber で同じ resolver を実装した」は技術的に意味のある比較データ

**トレードオフ**:
- 実装量 1.5-1.8 倍
- メンテナンスコスト
- Phase 4 以降の機能は両 Engine 実装が必要 (DNSSEC 等)

**緩和策**:
- Telemetry を Engine 非依存に保ち、Web UI は別リポジトリに切り出して Engine の都合から完全に隔離する
- Phase 5 以降は片 Engine 凍結も視野
- conformance test を共通化し、挙動の同一性を機械的に保証

### ADR-002: RactorEngine を先に作る

**背景**: 両 Engine を作るとき、どちらから着手するか。当初は FiberEngine 先行を採用していたが、RactorEngine 先行に変更した。

**決定**: RactorEngine を Phase 1 で先に完成させる。FiberEngine は Phase 3 に回す。resolver ロジックのデバッグ環境は、Phase 0 で作る「純粋層を素の単一スレッドループで駆動する同期リファレンスドライバ」が担う。

**根拠**:
- RactorEngine は production ターゲット。reference 用の Engine を先に作ってから本命を作るのは、確信があるなら順序が逆
- プロジェクトの未知数 (OpenSSL / sqlite3 の Ractor 互換性、socket の扱い、shareable 制約、メッセージング overhead) はすべて RactorEngine 側にある。先に作れば「Ractor で詰むかどうか」が最序盤で判明し、de-risk が早い
- プロジェクトの新規性と RubyKaigi 的価値は Ractor の角度にある。最も面白い部分に最も多くのイテレーション時間を割ける
- 純粋層と Engine の境界は、難しい方の consumer で先に検証した方が設計の歪みが早く出る。FiberEngine を先に作ると、純粋層の API が単一スレッド・共有メモリ前提の仮定を静かに取り込み、それが遅れて発覚するリスクがある

**却下した代替案 (旧 ADR-002): FiberEngine 先行**。実装が単純で resolver ロジックのバグを早期発見でき、RactorEngine の参照実装になる、という利点があった。だが「resolver ロジックのバグを早期発見」という最大の利点は、Phase 0 の同期リファレンスドライバで代替できる。`Pure::Iterative` は Engine 非依存なので、Ractor も async もなしに純粋層を dig が通るまで駆動でき、これがデバッグ環境兼 conformance の基準実装になる。よって FiberEngine を先に作る必然性は薄い。

**トレードオフ**:
- Phase 1 で resolver ロジックのバグと Ractor の罠が絡む期間がある → 同期リファレンスドライバとの差分比較で切り分ける
- 最初の実用マイルストーン (dogfooding 開始) が後ろにずれる → ただしずれた先は production engine なので、マイルストーンとしてはむしろ正直
- 最初の Engine には比較対象がなく conformance を differential にできない → 同期リファレンスドライバを「第 3 の実装」として基準に使う

**緩和策**:
- Ractor 互換性スパイクを Phase 0 に前倒し (旧プランでは Phase 2-3 着手前に分散していた)
- Phase 0 の同期リファレンスドライバを最後まで保守し、全 Phase で conformance の基準として使い続ける

### ADR-003: Web UI を別リポジトリにする

**背景**: Rack/Sinatra/Rails は Ractor との相性が悪い。加えて、フロントエンドは Ruby resolver とは独立した toolchain・リリースサイクルで開発したい。

**決定**: Web UI を `carbuncle-web` という別リポジトリに切り出す (pi-hole の `pi-hole/pi-hole` と `pi-hole/web` と同じ方針)。resolver リポジトリは Control Plane IPC (Unix domain socket + JSON-RPC) と telemetry DB スキーマという 2 つの契約だけを公開する。

**根拠**:
- フロントエンドが通常の SPA プロジェクトとして独立して進化できる
- resolver 本体に Web フレームワークや Ractor 互換性の懸念が一切入らない
- resolver 単体でヘッドレス運用でき、UI は完全にオプショナル
- resolver と UI のリリースが疎結合 (契約バージョンの一致のみが条件)
- 別プロセスなので Engine の再起動と独立して UI が生き続ける

**トレードオフ**:
- 契約 (IPC スキーマ + DB スキーマ) を明示的にバージョン管理・契約テストする必要がある
- 2 リポジトリ + 2 systemd unit で運用がやや複雑
- ローカル開発時に 2 リポジトリを並べる手間 (docker compose で吸収)

**却下した代替案**: resolver リポジトリ内に Web UI を同梱 (AdGuard Home 方式)。単一リポジトリで完結する利点はあるが、Ractor 互換性の懸念が resolver に入り込み、フロントの toolchain がリポジトリに混在する。Engine 抽象で resolver 本体を綺麗に保つ方針と相反するため却下。

### ADR-004: 純粋層の effect は記述子として返す

**背景**: 状態機械の effect (NS 問い合わせ、cache lookup) をどう表現するか。

**決定**: `[:query_ns, addr, packet]` のような Symbol タグ付きタプルを返し、Engine 側が解釈して実行。

**根拠**:
- callback / 継続より単純
- 純粋層が完全に副作用フリーになる
- テストで任意の effect 結果を inject できる

**代替案**: Algebraic effects 風 (`raise Effect`、Engine が `rescue`)。Ruby の例外メカニズムを使う手もあるが、過度に技巧的。

### ADR-005: wire codec の内部実装に `Resolv::DNS::Message` を使う

**背景**: プロジェクトは「フルスクラッチ」を掲げているが、wire format の encode/decode (圧縮ポインタ、共通 RR 型) は定型的で、自前実装してもバグの温床になるだけで技術的な学びは薄い。

**決定**: `Pure::Wire` の **内部実装** として標準添付の `Resolv::DNS::Message` を使う。ただし表現 (プロジェクト所有の frozen な `Message` struct) と `Pure::Wire` のモジュール境界はプロジェクトが所有し続ける。

**根拠**:
- 「フルスクラッチ」はプロジェクトの本質 (並行性モデル、iterative resolution、DNSSEC 検証、denylist) に適用すべきで、全バイトを手で書くことではない
- 圧縮ポインタ展開のような「正しく書けて当たり前・バグると地獄」のコードを持たずに済む
- `resolv` は標準添付なので Ractor 内 gem 非互換問題の多くを回避できる (ただし `resolv` 自体の Ractor 互換性は別途スパイクが必要)
- `Pure::Wire` のモジュール境界が seam になっているので、`resolv` が不適と分かれば内部だけ自前 codec に差し替えられる。決定の可逆性が高い

**トレードオフ / 制約**:
- `resolv` は DNSSEC RR (DNSKEY/RRSIG/NSEC/NSEC3/DS) を持たない → Phase 4 で自前補完
- `resolv` は EDNS0/OPT が弱い → 自前補完
- `resolv` の Ractor 互換性が未確認 → Phase 0 スパイク。動かなければ「`Pure::Wire` 内部の自前化」がフォールバック (表現と境界は変わらないので影響は `Pure::Wire` 内に閉じる)
- `Resolv::DNS::Message` は mutable → `Pure::Wire` の境界で必ず frozen な `Message` に変換し、可変オブジェクトを純粋層・メッセージングに漏らさない

**却下した代替案**: wire codec を全面自前実装。学びは薄くバグ表面積が大きい。ただし Phase 0 スパイクの結果次第ではこちらに倒れる余地を残す。

### ADR-006: リソース制限を純粋層で強制する

**背景**: DNS resolver の DoS 系脆弱性 (BIND CVE の最大カテゴリ) の多くは、再帰深度・CNAME チェーン長・sidequery 数・検証コストといった「上限の欠如または不備」に起因する。これらの上限をどのレイヤで強制するかを決める必要がある。

**決定**: 再帰深度、CNAME/DNAME チェーン長、sidequery 予算、応答サイズ/RR 数、DNSSEC 検証コスト (署名検証回数・鍵試行回数・NSEC3 反復回数) の上限を、すべて **純粋層** (`Pure::Iterative` / `Pure::Wire` / `Pure::DNSSEC`) で強制する。上限超過は純粋層が `[:fail, :servfail]` (または bogus) を返すことで表現する。per-client レートリミットと fetch limit のように I/O 状態に依存するものだけは Engine 側に置く。

**根拠**:
- 純粋層に置けば両 Engine が同一の制限を必ず継承する。Engine ごとに実装すると「片方だけ制限が漏れる」事故が起きうる
- 純粋層は I/O を持たないので、上限ロジックをネットワークなしで網羅的に fuzzing・テストできる (11.5)。DoS 耐性が回帰テストで保証できる
- 上限が状態機械の遷移として表現されるため、「どの条件で解決を打ち切るか」がコードを読めば自明になる

**トレードオフ**:
- 純粋層の `State` 構造体が、各種カウンタ (depth、chain length、sidequery 数) を持つ必要があり、状態がやや膨らむ
- per-client レートや fetch limit は I/O 状態依存なので純粋層に置けず、Engine 側との二箇所管理になる → 「純粋層 = 1 クエリ内の上限、Engine = クエリ横断の上限」と責務を明確に分ける

**関連**: 上限の具体値は §9.5「リソース上限の初期値 (Limits v0)」に集約。Unbound の既定値を初期値として流用し、Phase 1 で運用しながら調整する。

### ADR-007: Limits v0 を本書に表として持つ

**背景**: ADR-006 で「上限を純粋層で強制する」枠組みは決めたが、具体値が散ると Engine ごとに微妙な差異が入りやすい。

**決定**: §9.5 に `LIMITS_V0` 表を集約し、Phase 1 着手時のデフォルト定数として `Pure::Iterative.initial(query, limits:)` などに渡す形でコード化する。値の更新は本書のバージョンに紐づき、`v0 → v1` 昇格は ADR を伴う仕様変更扱いとする。

**根拠**: 「両 Engine + 同期ドライバ」が同一の上限を必ず継承するための最も単純な仕掛け。値が 1 箇所にあるので fuzzing と回帰テストの基準も自明。

**トレードオフ**: 値の更新ごとに本書 PR が必要になる。逆に「コードを読んで初期値を探し回る」状況を作らない利点が勝つと判断。

### ADR-008: Effect descriptor を closed set で凍結する

**背景**: `Pure::Iterative.next_action` の戻り値は当初例示にとどまり、Engine 実装者が新 effect を追加できる余地があった。Engine ごとに対応 effect 集合が分かれると「片方だけ動く挙動」が生まれる。

**決定**: §4.2 の表に列挙した effect 集合を v0 として **凍結** し、追加には ADR を必須とする。`:random_bytes` と `:now` を明示的に effect 化したことで、`Pure` 層から非決定性ソースを完全に追い出す。

**根拠**: Engine 等価性 (§5.1) の構造的保証。Engine 実装者は v0 の closed set だけを完全に覆えばよく、対応漏れがテストで検出可能。

**トレードオフ**: 新しい挙動の導入に ADR を 1 本起こす重さを許容する。

### ADR-009: Allowlist が常に Blocklist より優先する

**背景**: pi-hole / Blocky / Unbound RPZ など先行実装は実質「allowlist 優先」で揃っているが、構文的に明示しない実装もある。

**決定**: `Pure::Policy.match` は **`snapshot.allow` 一致を最優先** し、blocklist 側の一致を上書きする。per-rule のオーバーライドは持たない。

**根拠**: 設定の足し算で `*.example.com` を block しつつ `safe.example.com` を救う、というユースケースが自然に書ける。先行実装と挙動を揃えることで運用上の驚きを減らす。

**トレードオフ**: longest-match による細かな制御 (例: より specific な block で allow を再度上書き) はできない。必要なら ADR を起こして per-rule mode を導入する。

### ADR-010: Control Plane IPC は token + socket permission で認証

**背景**: Unix domain socket だけでも UID 隔離はできるが、resolver と Web UI backend を別 UID にする構成 (§9.3.8) では、Web UI backend を侵害された攻撃者が IPC を叩ける状態になる。多層防御として token も持つ。

**決定**: resolver 起動時に `SecureRandom` で生成した token を `control.token_file` に書き、IPC では `Authorization: Bearer <token>` 相当をフレームヘッダで送る。socket は専用 group + mode 0660、token ファイルは mode 0640。再起動ごとに token はローテーションされる。

**根拠**: 認可コンテキストが明示的になり、token ファイルへの読み取り許可で「誰が IPC を叩けるか」を group とは独立に制御できる。

**トレードオフ**: 再起動で token が変わるため、Web UI backend は token ファイルを常時 watch するか毎リクエスト読み直す必要がある。LAN 内利用なので運用負担は小さい。

**2026-11-02 訂正**: 「専用 group」(`carbuncle-web`) は一度も効いていなかった。`deploy/systemd/carbuncle-resolver.tmpfiles` が `/run/carbuncle` の group を `carbuncle-web` にしていたが、unit の `RuntimeDirectory=carbuncle` が起動のたびにディレクトリを作り直し、group を unit の `Group=carbuncle` に戻していた。Web UI (carbuncle-web) はデプロイしておらず予定も無いので、その前提を外して `carbuncle:carbuncle` に揃え、tmpfiles を削除した。また、`control.token_file` が未設定でもトークンをメモリ内に作っていたため認証が有効のままになり、誰もトークンを読めず制御面を使えなかった。未設定なら認証しないようにした (ADR-074、Phase 6 spec F-3 / R-34)。

### ADR-011: 同一クエリの coalescing を Engine 側で実装する

**背景**: 同一 in-flight クエリが重複すると、cache miss → 同じ NS への重複クエリ → cache 多重書き込み、と cache stampede が起きる。

**決定**: 両 Engine とも「Key → 待機キュー」の in-flight table を持ち、同一 `Cache::Key` の解決が in-flight である間に来た新クエリは新規 iterative を開始せず、既存解決の完了を待ってから同一応答を返す (§5.3)。実装場所は Cache Ractor (RactorEngine) / `Async::Condition` (FiberEngine)。

**根拠**: ロジック自体は単純で、Cache を所有するコンポーネントに置けば二重管理にならない。両 Engine とも cache の前段に位置するので競合解決の自然な置き場所。

**トレードオフ**: 1 つの遅い iterative に他クライアントがブロックされる。タイムアウトは total resolve timeout (§9.5) で打ち切られるため、最悪 5s 程度の待ち。home use 想定では許容範囲。

### ADR-016: fuzz 本格運用は Phase 1.5 で smoke、長時間 fuzz は段階導入

**背景**: Phase 0 spec §2.4 で「Ruby 4.0.4 環境で 5 分 fuzz して crash しない」を完了基準として挙げたが、選定する fuzzer (`ruzzy` / `kisaten` / 他) が Ruby 4.0.4 で安定動作するかは未確認。Phase 0 では smoke 実行のみで通し、ダウングレード条項を発動して本格運用を後送りとしていた。

**決定**: 本格的な長時間 fuzzing は **次の段階順序** で導入する:

1. **Phase 1.5 まで**: `rake fuzz:wire` / `rake fuzz:iterative` を Phase 0 で作った smoke 形式 (seed corpus を 1 度 stdin に流して crash しないか) で継続。CI でも smoke ジョブとして 1 分以内に終わるレベル
2. **Phase 2 で fuzzer 選定の本確認**: `ruzzy` の Ruby 4.0.4 動作確認スパイクを Phase 2 で実施 (Phase 2 spec の管掌外なら別 spec で)
3. **Phase 3 以降で長時間 fuzz**: fuzzer 選定後、nightly CI で 5 分〜30 分の coverage-guided fuzz を回す。crash したら issue 化

**根拠**: fuzzer は本来「resolver の reliability 担保」のためのものだが、Phase 0/1/1.5 段階では新規コードの追加が多く、長時間 fuzz は false positive (実は spec で許容される入力に対する DecodeError) でノイズになる。本気の fuzz 体制は **コードベースが安定する Phase 3 以降** が割に合う。

**トレードオフ**: 長時間 fuzz を遅らせる間、Pure::Wire / Pure::Iterative の DoS 系バグが Phase 1.5 まで眠るリスク。ただし両者は単純な確率モデルでテスト網羅できる範囲が広く、unit test (Phase 0) と conformance test (Phase 1.5) で大半はカバーされる。

**関連**: Phase 0 spec §2.4、Phase 0 spec §8.3 (fuzz harness 雛形)、`spikes/ractor_compat/fuzzer.md`

### ADR-017: Listener 構成 = SO_REUSEPORT × N + 1 socket 1 Ractor 直列

**背景**: RactorEngine の Listener 層をどう組むか、Phase 1 で大きな設計選択になった。候補は (a) `Ractor.receive_if` で recv と reply を多重化する案、(b) 1 Listener Ractor = 1 socket で recv → Iterator 依頼 → reply 受信 → クライアント送信 をシリアルに回し、`SO_REUSEPORT` で N 並列する案、(c) 中央 acceptor + dispatch する案。

**決定**: **(b) 1 socket 1 Ractor 直列 + SO_REUSEPORT × N** を採用する。デフォルトの並列度 (`workers_per_listener`) は CPU コア数 × 4。

**根拠**:
- Listener のコードが SyncDriver と等価で読みやすく、`Ractor.receive_if` を絡めた状態管理が不要
- 1 接続 = 1 Ractor の専有時間 ≒ `total_resolve_timeout_ms` (5 秒) なので、スループットを稼ぐには並列度が支配的。`SO_REUSEPORT` は Linux 専用だが本プロジェクトは Linux のみ公式サポート (§9.4.2)
- 中央 acceptor + dispatch 案 ((c)) は Ractor 往復を 1 hop 増やすので Phase 1 では棚上げ

**トレードオフ**:
- 並列度が低いと total_resolve_timeout 中の上流 NS 待ちで Listener が枯渇する。`workers_per_listener = Etc.nprocessors * 4` を default にして対処
- macOS では `SO_REUSEPORT` の挙動が違う (Linux のような per-socket dispatch ではなく BSD 旧互換)。macOS は開発時の best-effort で十分 (§9.4.2)

**将来の見直し条件**: Phase 1.5 P1-S1 で Listener / Iterator 各所に `ractor.msg` event の emit 機構を追加した (`spikes/phase1/p1_s1.md`)。Phase 2 dogfooding 期間中に `logging.level=debug` で実環境計測を行い、Ractor 往復が全体 latency の 30% を超えた場合は中央 acceptor + dispatch 案 ((c)) への移行を検討する。

**関連**: §7.1 / §7.2、Phase 1 spec Q2、`spikes/phase1/p1_s1.md`

### ADR-018: Worker-local cache invalidation 戦略 = 全 flush 開始

**背景**: §4.5 で「中央 Cache 更新時に全 worker-local cache へ flush 通知をブロードキャスト」を既定設計とした。実際には (a) 全 flush (該当 key だけでなく WL cache 全消し)、(b) per-key broadcast (該当 key だけ delete) の 2 案がある。

**決定**: Phase 1 では **(a) 全 flush** で開始。Phase 1.5 P1-S3 で `WL cache hit ratio` を計測し、`hit ratio < 80%` が `QPS > X` で観測されたら **(b) per-key broadcast** に切り替える ADR を別途起こす方針。

**根拠**:
- 全 flush は実装が極めて単純 (`iterators.each { |r| r << [:wl_cache_flush] }`)
- 家庭内利用想定 (< 5000 qps、< 50 端末) では中央 Cache 更新頻度が低く、全 flush でも hit ratio はそれほど落ちないと予想
- per-key broadcast は CacheRactor の状態管理を増やし、メッセージ流量も増える。先取りせず計測で必要性を判断する

**Phase 1.5 P1-S3 calibration 結果**: 50 unique qname を温めて 300 回 replay すると hit ratio = 100% @ QPS 3870 (中央 Cache への新規 put が起きないため WL flush も発火しないシナリオ)。実環境の混在クエリでの hit ratio は **Phase 2 dogfooding 期間中に `Engine#stats` の `cache_hits` / `cache_misses` 推移を取って観測** する。

**per-key broadcast への切替条件**: hit ratio < 80% が QPS > 1000 で継続的に観測されたら、Phase 3 で以下の実装変更 PR を起こす:

- `CacheRactor` の `[:put, ...]` ハンドラ内で `iterators.each { |r| r << [:wl_cache_invalidate, key] }` に変更 (全 flush から per-key へ)
- `WorkerLocalCache#delete(key)` を追加 (現状 `flush!` のみ)
- Iterator の main loop に `[:wl_cache_invalidate, key]` ハンドラを追加

**トレードオフ**: 全 flush では WL cache が無意味に近い QPS 帯が存在する可能性。Phase 3 で計測値を trigger に切替えるという段階的移行を取る。

**関連**: §4.5、§7.4、Phase 1 spec Q6、`spikes/phase1/p1_s3.md`

### ADR-019: Wire codec は self-impl を継続 (P1-S5 結果反映)

**背景**: Phase 0 では `Pure::Wire` の内部実装に標準添付の `Resolv::DNS::Message` を使う方針 (ADR-005) だったが、機能要件 (EDNS / multi-question / EncodeError 検証) の都合で **Phase 0 中に自前 codec** を採用した。Phase 1 Q14 で「Phase 1.5 中に Resolv ベースの試作を行い、ベンチで採否を確定する」と決めた。

**決定**: Phase 1.5 P1-S5 で比較ベンチを実施した結果、**self-impl を継続する**。

P1-S5 計測値 (Ruby 4.0.4、`02_response_a.bin` を 10000 回 round-trip):

| 操作 | self-impl | resolv |
|------|-----------|--------|
| decode | 0.2516 s | 0.1911 s (resolv 24% 速い) |
| encode | 0.081 s | 0.1019 s (self-impl 26% 速い) |

**根拠**:
1. 性能差は decode / encode で逆方向、平均すると ±30% 以内 (spec §6.7 の self-impl 維持 ライン)
2. self-impl は `EncodeError on count mismatch` を実装済み — Phase 0 spec §6.1 の要件で、Pure::Iterative が組み立てる Message のバグ早期発見に有用。Resolv にはこの検出機構がない (encode 時に count を再計算する)
3. Phase 4 で DNSSEC RR (DNSKEY/RRSIG/NSEC/NSEC3/DS) を扱う場合、Resolv はこれらの RR 型を持たないので自前補完が必要 — どのみち codec の一部は手書きになる
4. 移行コスト (codec 切替 + RBS 更新 + 既存テスト調整) を Phase 3 で支払う割に benefit が薄い

**ADR-005 の取り扱い**: ADR-005 は「resolv 流用が既定、ただし Phase 0 スパイクで覆る余地あり」と書かれている。本 ADR で **「フォールバック条項を発火させた状態を維持する」** を明示。ADR-005 を Superseded にはしない (将来 Resolv 採用に戻る余地を残す)。

**2026-12-30 訂正**: 比較は同じ仕事をしていなかった。`Resolv::DNS::Message#encode` は名前を圧縮するが、self-impl の encode は圧縮しておらず、ADR-005 が `resolv` に任せていた「圧縮ポインタの再構築」はこのとき抜け落ちた。表の encode の差 (self-impl が 26% 速い) は一部これによるもの。ADR-075 で圧縮を入れた (`02_response_a.bin` の encode は 1 回 7.5µs → 9.4µs)。

**関連**: ADR-005、Phase 1 spec Q14、`spikes/phase1/p1_s5.md`

### ADR-020: Coalescing key の粒度は (qname, qtype, qclass) のみ

**背景**: §5.3 / ADR-011 で in-flight coalescing を入れたが、key の粒度をどこまで細かく持つか (DO bit を含めるか、client EDNS family で分けるか) を決める必要があった。

**決定**: Phase 1 で coalescing key を `Pure::Cache::Key.new(name_lc:, qtype:, qclass:)` の 3 タプルに固定する。DO bit / client family / ECS subnet は含めない。

**根拠**:
- §4.5 で Cache::Key そのものが (name_lc, qtype, qclass) なので、key を coalescing と cache で共通化できる
- Phase 0/1 では ECS / DO 別キャッシュ分割は未対応であり、coalescing だけ細かく分けても意味が薄い
- DO 別キャッシュは Phase 4 で `Cache::Entry#dnssec_state` で区別する設計 (§4.5)、coalescing は応答時点まで同一 iterate を共有して問題ない

**トレードオフ**: ECS や client family ごとに上流挙動が変わるシナリオが将来出てきたら、coalescing key を拡張する必要がある。その時点で本 ADR を Supersede する。

**関連**: ADR-011 / Phase 1 spec Q5

### ADR-021: Supervisor の restart backoff は即時 + 上限 3 回 / 60s

**背景**: §7.9 Supervisor が死んだ Ractor を再生成する際の戦略を決める必要があった。indefinite な高速 restart loop は CPU 食いになる。

**決定**: Phase 1 では **指数バックオフなしの即時再生成** を採る。同一 role が 1 分以内に 3 回以上死んだら Supervisor 自身が `raise "too many restarts of #{role}"` して、systemd レベルで full process restart させる。

**根拠**:
- 単一 Iterator や Cache Ractor の transient 死亡は即復旧が望ましい (1 query 分の影響だけで済む)
- 同一 role が 1 分に 3 回以上死ぬのは構造的な問題 (依存破壊 / 設定不整合) のサインで、process を一度落として cleanly に再開した方が分析しやすい
- systemd `Restart=on-failure` + `StartLimitIntervalSec / StartLimitBurst` で frequency limiting も二段防御できる

**トレードオフ**: 1 分 3 回 という閾値は Phase 1 では固定値。Phase 2 計測後に調整可能にするかは ADR 別途。

**2026-11-02 訂正**: Supervisor は一度も起動されていなかった。`Engines::Ractor::Supervisor` は実装されているが、`Engine` は `@supervisor = nil` のままで `Supervisor#monitor` を呼ぶ箇所が無い。死んだ Ractor は再生成されず、`supervisor.ractor_died` も出ず、1 分 3 回でプロセスを落とす経路も動いていない。仮に起動しても、`handle_death` の `raise` はループの `rescue => e` に飲まれてプロセスは落ちない。設計レビュー (Phase 6 spec R-29) で判明した。本番は FiberEngine で動いているので、Supervisor を直す代わりに既定エンジンを `fiber` に変え (ADR-073)、`engine: ractor` で起動したときは `driver.ractor_unsupervised` を warn で出す。Supervisor の起動は、Ractor を本番で使う予定ができたときに別 spec で行う。

**関連**: §7.9 / Phase 1 spec Q41

### ADR-022: Ractor `receive(timeout:)` / `select(..., timeout:)` 未サポートのフォールバック

**背景**: Ruby 4.0.4 の Ractor API は `receive(timeout:)` および `select(..., timeout:)` をサポートしていない (Phase 1 spec P1-S2 スパイクで確認)。Phase 1 spec で前提としていた "Ractor 内タイマー" が実現できない問題が発覚した。

**決定**: タイマー系処理 (Policy Gate Ractor の `policy.refresh_interval` 周期 fetch、Listener / Iterator の stop シグナル non-blocking lookahead) を以下のフォールバックで実装する:

- **周期タイマー**: Ractor 内で `Thread.new { loop { sleep(interval); ractor << [:periodic_tick] } }` を立て、Ractor 本体は通常の `Ractor.receive` で `:periodic_tick` / `:reload` / `:stop` を待つ
- **stop シグナル non-blocking 確認**: socket close 駆動。Engine#stop が listener socket を close すると `IO.select` / `recvfrom` が IOError で抜けるので、それを rescue してループ break。`Ractor.receive` を blocking のまま使ってよい
- **Listener 内 inbox lookahead**: 必要としない構成にする (Phase 1 spec Q2 確定で「1 socket 1 Ractor 直列」を採用したので、Listener は次の `Ractor.receive` でしか stop を受けない)

**根拠**: Ractor の現状 API に追随するための実装的妥協。将来 Ruby が `receive(timeout:)` を実装した時点で本 ADR を Supersede し、Thread フォールバックを撤廃する。

**トレードオフ**:
- Ractor 内 Thread が増えるとデバッグ複雑度が上がる (Ractor が「自分の中の Thread を持つ」設計は珍しい)
- socket close 駆動の stop は close 順序を間違えると Ractor が hang する。Engine#stop のシャットダウンシーケンスを慎重に書く

**2026-11-02 訂正**: 「stop シグナル non-blocking 確認: socket close 駆動。Engine#stop が listener socket を close する」は実装されていない。listener のソケットは Ractor の中で作られ、`Engine#shutdown_sequence` は各 Ractor に `:stop` を送るだけで、ソケットは閉じない。listener ワーカーは次の `Ractor.receive` でしか `:stop` を受けないので、応答を返さないまま死んだ Iterator を待っているワーカーは停止もしない。Supervisor も起動されていない (ADR-021 の訂正)。設計レビュー (Phase 6 spec R-29) で判明し、Ractor を既定エンジンから外した (ADR-073) うえで、修正は後続に送った。

**関連**: §7.10、Phase 1 spec P1-S2 (`spikes/phase1/p1_s2.md`)

### ADR-026: sqlite3 Ractor 戦略 = main thread Thread 所有 + TelemetryRactor relay

**背景**: Phase 2 spec §6.1 の TelemetryDB は当初「Telemetry Ractor が `SQLite3::Database` を直接所有して `:record_query` で insert する」設計だった。Phase 2 spec Q15 で「sqlite3 gem の Ractor 互換性は P2-S1 スパイクで確認、動かなければ Thread 隔離 (Telemetry Ractor → in-process Queue → main thread が SQLite を引く) にフォールバック」と書かれていた。

P2-S1 (2026-05-23) で確認した結果:

- `sqlite3` 2.9.4 + Ruby 4.0.4 では `SQLite3::Database#open_v2` が **`Ractor::UnsafeError`** で必ず落ちる (Ractor-unsafe メソッドマーク)。`:memory:` も file path も同じ。Ractor 内で `Thread.new` を立ててその中で呼んでも同じ (unsafe チェックは Ractor 単位、Thread 単位ではない)。
- `SQLite3::Database` インスタンスは `T_DATA` で `make_shareable` も copy も不可。Ractor 間で渡せない。
- main Ractor (= main thread) で open して操作するパスのみ動作する。

詳細: `spikes/phase2/p2_s1.md`。

**決定** (G1 実装時 2026-05-24 に追加発見で改訂):

1. **`TelemetryDB`** (`lib/carbuncle/resolver/shared/telemetry_db.rb`) は純粋な Ruby class とし、SQLite3::Database を保持する。**main thread からのみインスタンス化される**。
2. **`TelemetryRactor`** はメッセージング hub として残し、`[:record_query, row]` を受けたら in-memory counter を更新したのち **`main_ractor << [:db_write, row]`** で main Ractor (= Engine#start を呼んだ Ractor) の inbox に push する。SQLite には触らない。

   > **追加発見**: 本 ADR の当初草稿は `Ractor.yield [:db_write, row]` を使う設計だったが、G1 実装中に **Ruby 4.0.4 で `Ractor.yield` が singleton method から削除されている** ことが判明 (`Ractor.singleton_methods` に `:yield` 不在)。代替として TelemetryRactor の spawn 引数 `main_ractor:` で main Ractor 参照を受け取り、`main_ractor << msg` で送るパターンに変更した。Ractor 参照自体は shareable。
3. **`Engine#start`** (main thread) で 2 つの Thread を起動:
   - **router Thread**: `loop { msg = ::Ractor.receive; case ...; when :db_write|:rollup|:sweep; writer_queue << msg; when Hash with :_uptime_sec; stats_queue << msg }` で main Ractor inbox を drain し、型ごとに振り分ける。
   - **writer Thread**: `loop { msg = writer_queue.pop; case msg.first; when :db_write; db.insert_query(...); when :rollup; db.rollup_hour(...); when :sweep; db.drop_old_partitions(...) end }` で SQLite 書き込み。
4. **`Engine#stats` の snapshot 取得**: 既存 `telemetry << [:dump, ::Ractor.current]; ::Ractor.receive` パスは router Thread が main inbox を占有するため衝突。router Thread が snapshot Hash を `stats_queue` に流し、`Engine#stats` は `stats_queue.pop` で受け取る形に切替 (router Thread 不在時 = `db_path: nil` のときは Phase 1 互換で `::Ractor.receive` 直接)。
5. **rollup / retention タイマー**: TelemetryRactor 内で `Thread.new { loop { sleep; Ractor.current << [:rollup_now] } }` を立てる (Ractor 内 Thread は SQLite に触らないので OK)。tick を受けると TelemetryRactor が `main_ractor << [:rollup, hour_ms, provisional]` で流し、writer Thread が DB 操作する。

**根拠**: sqlite3 gem の `Ractor.unsafe` マークを変えるには gem 本体の修正が必要で carbuncle のスコープ外。本 ADR の方式なら gem に手を入れずに対応でき、Ractor 設計の枠組み (Engine + Supervisor + Ractor 群) は維持できる。router + writer の 2 Thread は main thread 上で完結し、Ractor の isolation を侵さない。

**トレードオフ**:

- Engine の main thread に Thread が 2 本増える (router + writer)。Engine#stop で順序立てて join する必要あり (`__router_stop__` 自送信 + writer queue に `__writer_stop__`)。
- TelemetryRactor の SQLite 書き込みパスは「main Ractor inbox → router Thread → writer queue → writer Thread」と段数が増える。レイテンシは telemetry の fire-and-forget 性質上問題にならない (DNS 応答パスには乗らない) が、観測する際は段ごとに JSON ログを出すこと。
- `Engine#stats` の `::Ractor.receive` を `stats_queue.pop` に切替えたため、Phase 1 互換コードを残す必要がある (router Thread を起動するかどうかは config の `telemetry_db_path` 有無で分岐)。
- 将来 sqlite3 gem が Ractor-safe になれば、router + writer Thread を削除して TelemetryRactor 内に取り込み直せる。本 ADR を superseded にして単純化する余地を残す。

**関連**: Phase 2 spec §6.1 / Q15、`spikes/phase2/p2_s1.md`、ADR-022 (Ractor タイマーフォールバック)、ADR-023 / ADR-024 (rollup / retention タイマーの実装場所)

### ADR-023: retention sweep = Telemetry Ractor 内 Thread

**背景**: Phase 2 spec §6.1 / Q1 で retention sweep (`queries_YYYYMMDD` 古いパーティションの DROP) の実装場所が論点になった。外部依存ゼロ (cron / systemd timer なし) + 観測しやすい一元化が要件。

**決定**: TelemetryRactor 内で `Thread.new { loop { sleep 3600; ::Ractor.current << [:retention_sweep] } }` を立てる。tick を受けて TelemetryRactor が `main_ractor << [:sweep]` を流し、writer Thread が `TelemetryDB#drop_old_partitions(Time.now)` を実行する。

**根拠**: cron / systemd timer 外部依存を持たない設計を Phase 0 から貫いている (ADR-016 fuzz 運用と同じ思想)。Ractor 内 Thread は SQLite を直接叩かないので unsafe error は出ない (ADR-026 + P2-S1 spike で検証)。1 時間 1 回の sweep は overhead 無視できる。

**トレードオフ**: Telemetry Ractor 内に Thread が 1 本 (rollup 用と合わせて計 2 本) 入る。シャットダウン時の Thread join 順序に注意。Ractor 終了 (`:stop`) で内部 Thread は自動的に GC されるので明示的 kill は不要。

**関連**: ADR-026 (writer Thread)、ADR-024 (rollup タイマー)、Phase 2 spec §6.1 / Q1

### ADR-024: stats_hourly rollup = 1 時間バッチ + 5 分 provisional

**背景**: Phase 2 spec §6.1 / Q2 で `stats_hourly` テーブルの更新タイミングが論点になった。Web UI からの読み出し時点で「現在進行中の hour も含めて」見えてほしい (operator が今日のブロック率を即座に確認したい) 一方、過去の hour は確定値で残したい。

**決定**: TelemetryRactor 内で `Thread.new { loop { sleep 60; ... } }` を立て、60 秒に 1 回 `[:rollup_now, hour_ms, true]` を送る。writer Thread が `TelemetryDB#rollup_hour(hour_ms, provisional: true)` を実行し、現在 hour の `stats_hourly` 行を UPSERT (`provisional = 1`)。hour 境界を跨いだら次の tick で `provisional = false` で finalize される (`ON CONFLICT(hour) DO UPDATE` で同じ行を上書き)。

`provisional INTEGER NOT NULL DEFAULT 0` を contract v1 で `stats_hourly` に含める。UI クライアントは `provisional = 1` の行を視覚的に区別して表示する (striped 等)。

**根拠**: バッチ集計 + 短い provisional refresh で「確定 hour は変わらない、現在 hour だけ毎分更新」というクリーンな契約を実現できる。p99 / その他高コスト集計を Phase 3 で追加するときも、`provisional = 1` 行を毎分丸ごと書き直すことで実装が単純化される。

**トレードオフ**: 60 秒に 1 回 sweep + writer 経由なので、ピーク時の writer queue 滞留に注意。実用上 60 秒 1 回 + retention sweep 1 時間 1 回 = `:sweep` メッセージは無視できる量。Phase 2 spec §6.1 のサンプルコードでは 5 分 (300 秒) ごとを想定していたが、実装は 60 秒に短縮 (実装簡略化)。Web UI 体感の鮮度が問題になれば Phase 3 で短縮検討。

**関連**: ADR-023 (retention タイマー)、ADR-026 (writer Thread)、Phase 2 spec §6.1 / Q2

### ADR-025: Control Plane token auth フレーム形式 = 接続 1 行目 `auth: Bearer <token>`

**背景**: Phase 2 spec §6.3 / Q4 で IPC 認証フォーマットを決める必要があった。HTTP `Authorization: Bearer` ヘッダーは慣例的だが、JSON-RPC 2.0 over UDS では「最初の 1 メッセージ」を auth に使うか別フレームに使うかの設計選択がある。設計 doc §8.3 の "Authorization: Bearer" は HTTP 風表記の引用。

**決定**: 接続直後の **1 行目を `auth: Bearer <hex64>\n`** にする。`auth:` ヘッダー名は case-insensitive で受け、`Bearer ` 以降の token 値は厳密一致 (`OpenSSL.fixed_length_secure_compare`)。一致しなければ `{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}` を返して接続 close。token が `nil` で起動された場合 (development / Phase 1 backwards-compat) は auth check 自体を skip。

```
Client -> Server:
  auth: Bearer <64-char hex>\n
  {"jsonrpc":"2.0","method":"stats","id":1}\n

Server (token 一致):
  {"jsonrpc":"2.0","result":{...},"id":1}\n

Server (token 不一致 / auth 行 missing / silent client):
  {"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}\n
  (connection close)
```

token 自体は `SecureRandom.hex(32)` (32 byte hex = 64 char) で Engine 起動時に生成し、`config.control.token_file` に mode 0640 で永続化される (carbuncle-web 等のクライアントが読む)。`config.control.token_file = nil` のときは token はメモリ内のみ (テスト用)。

実装上、`conn.gets` は IO.select で 2 秒 timeout 付き — silent client が server を長時間掴むことを防ぐ。

**根拠**: HTTP-style ヘッダーは見慣れた表現で運用者が `socat - UNIX-CONNECT:...` で手動デバッグするとき書きやすい (`printf 'auth: Bearer X\n{"jsonrpc":...}\n'`)。JSON-RPC 2.0 仕様には認証フィールドがないので、メソッド呼び出しの前に out-of-band 1 行を置く方式が無難。HTTP fully 互換にしない (`Content-Length` 等は持たない) ので「JSON-RPC over UDS + auth プリアンブル」という独自仕様だが、用途が IPC ローカルに限定されているので問題なし。


**2026-11-02 訂正**: 「`IO.select` の 2 秒で無音のクライアントを切る」は最初の 1 バイトにしか効いていなかった。1 バイト届けば `select` は返り、その後の `conn.gets` は改行まで期限も長さの上限も無く待った。1 バイト送って止まる接続で、Ractor では制御面の accept ループが止まり、Fiber では接続ごとの fiber が際限なく増えて DNS と fd を奪い合った (Phase 6 spec R-36)。`gets_with_timeout` は 1 行全体に 2 秒の期限を掛け、`MAX_REQUEST_BYTES` (64 KiB) を超える行は読まずに切る。行の後ろまで読んだバイトは、呼び出し側のバッファに残して次の行に使う。Fiber の制御面は同時に `MAX_CONNECTIONS` (16) 本までで、超えた接続は accept 直後に閉じる。どちらも定数で、limits にはしない (使うのは管理者だけ)。
### ADR-027: sidequery (glueless / out-of-bailiwick NS 解決) = 純粋層のサブ解決スタック

**背景**: Phase 0 spec §329 / §385 は「glue の無い (または bailiwick 外で破棄した) NS は `addr=nil` の候補として積み、`next_action` がその NS 名の解決を sidequery として要求する」と規定していたが、実装は `# Phase 0 simplification: skip such candidate` で addr=nil 候補を全スキップしており未実装だった。実 DNS では TLD のネームサーバ (例 `example.com` → `ns.cloudflare.com`、`.dev` は glue を返せない) が glueless out-of-bailiwick なケースが多く、家庭内 dogfooding で `app.example.com` 等が SERVFAIL することで発覚 (2026-06-06)。

**決定**: sidequery を **純粋層 (`Pure::Iterative`) のみ**で実装し、エンジン (`RactorEngine` の Iterator / `SyncDriver`) は無改変とする。両エンジンは `next_action` / `apply_*` を回す純粋 effect 解釈器なので、sidequery は「`State` に中断中の親をリンクしたサブ解決を積み、追加の `[:query_ns]` を出す」形で表現できる。

- `State` に `parent` (中断中の親、nil=トップレベル) / `root_hints` (サブを root から起動) / `oob_targets_used` / `sidequery {ns_name:, family:}` を追加。
- addr=nil 候補を選んだら `start_sidequery`: NS 名の A を root から解決するサブ State を返す (親は `parent` に退避)。
- 終端遷移を単一ヘルパ `settle(state, kind, payload)` に集約。トップレベルはクライアント応答 (`:done`/`:failed`) を生成、サブは `resume_parent` で親へ積み戻す。
- **A 先・AAAA フォールバック**: NS 名はまず A を解決し、空なら AAAA を試す (NS 到達には 1 アドレスで足り、budget 半減・v4-only でも安全)。
- **DoS 上限**: `sidequery_budget` (32) と `max_out_of_bailiwick_target` (12) を**解決全体で共有**し親子で thread。
- **循環検出**: in-domain glueless (lame) NS と、parent チェーンに同名が既出のケースを skip。
- QNAME minimization は親の方針 (`qname_minimization`) をサブが継承。

**根拠**: spec が想定した「`[:query_ns]` を出す」モデルに合致し、エンジン 2 実装を触らず純粋層のテストで完結できる。

**追補 (同日)**: sidequery が `ns1.example.net` を解決する際、QMIN 中間 `ns.cloudflare.com. NS` が NODATA (空非終端) を返し前進できずループする実機バグを受け、`apply_response` の中間段で「NS が無く NOERROR (NODATA) なら minimization を 1 ラベル前進し同サーバへ再問い合わせ」(RFC 9156 §2.3) も実装。NXDOMAIN は RFC 8020 準拠で前進させず finalize する。中間 NS アドレスのキャッシュ・per-depth の `target_fetch_policy` は引き続き follow-up。

**2026-11-02 訂正**: 中間段の扱いは上の追補と食い違っていた。(1) 中間段の NXDOMAIN は finalize せず、最小化をやめて同じサーバに完全な qname で聞き直す (2026-06-06 の 8c6d2dc。awsdns が空非終端に NXDOMAIN を返すため、RFC 9156 §2.4.1)。(2) 「NOERROR なら前進」は実際には「NXDOMAIN 以外なら前進」で、SERVFAIL や REFUSED でも 1 ラベル前進し、NS が載っていれば紹介として降りていた。Phase 6 spec D-1 (R-18) で、NOERROR と NXDOMAIN 以外の rcode は中身を使わないようにした。中間段では最小化をやめて完全な qname で聞き直し (Unbound の緩和モードと同じ。最小化した問い合わせにだけエラーを返す権威がある)、最終段では次のサーバへ進む。

**2026-11-02 訂正 (2)**: 「in-domain glueless (lame) NS を skip」は、キャッシュに NS 名のアドレスがあっても捨てていた。別の委任のグルーや以前の回答でアドレスが分かっていても使わず、そのゾーンの NS がすべてゾーン内でグルーが無ければ SERVFAIL になった (Phase 6 spec R-20)。グルーの無いゾーン内 NS は、キャッシュだけを引くサブ解決 (`sidequery[:cache_only]`) にした。A、続いて AAAA を引き (グルーも可、ADR-070)、どちらも無ければ従来どおり飛ばす。上流には問い合わせず、`sidequery_budget` も `max_out_of_bailiwick_target` も使わない。

**関連**: Phase 0 spec §329 / §385、`test/pure/iterative/test_sidequery.rb`、`運用ログ (非公開)` incident。同時期に CNAME クロスゾーン解決 (`follow_cname` を root 再解決 + CNAME 鎖累積) と QMIN の NS-in-answer descend も修正。

**トレードオフ**: token をメモリ + 平文ファイルで持つので、ホストのファイルシステム読み取り権限を持つ攻撃者は token を取れる (root / carbuncle-web group メンバー)。systemd `RuntimeDirectory=carbuncle` + mode 0750 + `RuntimeDirectoryMode=0750` でこれを抑える (§9.4.2)。token rotation は resolver 再起動でのみ — Phase 5 で rotation API を検討する余地あり。

**関連**: ADR-010 (Control Plane token + socket permission、上位方針)、Phase 2 spec §6.3 / Q4、`lib/carbuncle/resolver/engines/ractor/control_plane_ractor.rb` の `token_ok?`

### ADR-028: FiberEngine の I/O = 素 socket + `Fiber.scheduler`

**背景**: design doc §6.2/§6.3 の FiberEngine 擬似コードは旧 `async-io` gem の `Async::IO::Socket` / `Async::IO` を前提にしていたが、現行 `async` 2.x はこれを廃し、`Fiber.scheduler` 配下で **素の Ruby socket がそのまま協調的にノンブロッキング化**される方式に移行した。

**決定**: FiberEngine は `async` gem を **reactor / scheduler の供給のみ**に使い、`UDPSocket` / `TCPServer` をそのまま使う。`recvfrom` / `IO#wait_readable` / `accept` 等が透過的に fiber を yield する。`Async::IO` 系は使わない。design doc §6.2/§6.3 の擬似コードは本 ADR で事実訂正されたものとして扱う (下記 §6 追補参照)。

**根拠**: 依存を最小化 (async-io の追加依存を避ける) し、現行 async の標準作法に一致。Pi (aarch64) で `io-event` C 拡張の native build が通ることを Phase 3 着手時に確認。

**関連**: Phase 3 spec §6.1、`lib/carbuncle/resolver/engines/fiber/*`

### ADR-029: `async` gem 採用とバージョン固定

**決定**: `async` を gemspec `add_dependency` で `~> 2.0` 悲観固定する (ractor-only 利用者にも入るが、FiberEngine が gem 同梱である以上正当)。async 2.x + `Fiber.scheduler` は十分枯れている前提で、design リスク表の「不可ならスケジューラ自作」フォールバックは発動しない (成熟度スパイクは Phase 3 完了基準に含めない)。

**関連**: Phase 3 spec §4 / §6.1

### ADR-030: FiberEngine の coalescing = `Async::Condition` ベース

**決定**: FiberEngine の in-flight coalescing は単一スレッドの素 Hash + `Async::Condition` で実装する。`Cache#lookup` が `[:hit, entry]` / `[:wait, cond]` / `[:iterate]` を返し、leader が解決完了時に `cond.signal([:resolved, entry])`、失敗時に `[:failed]` を配る。RactorEngine の中央 CacheRactor の in-flight table と等価 (ADR-011)。conformance は「同一 key 同時 N 本で upstream iterate 1 本」で両 Engine + SyncDriver に課す。

**根拠**: 単一スレッドなので `lookup` (get-miss → in-flight 登録) は await を挟まず race-free。Ractor の中央 Ractor 相当を fiber 内オブジェクトで再現できる。

**関連**: ADR-011 (coalescing 上位方針)、Phase 3 spec §6.4、`test/engines/conformance/test_coalescing.rb`

### ADR-031: telemetry / control plane / cache-write / token-bucket の Ractor/Fiber 共有コード抽出

**決定**: Ractor/Fiber 双方が使うロジックを `Shared` へ抽出する:

- `Shared::ControlPlane` — JSON-RPC handler / auth / token 照合 / dispatch / set_config / mask_secrets / control token 生成。副作用は **backend プロトコルオブジェクト** (`reload_policy` / `flush_cache` / `stats` / `engine_info` / `config_snapshot`) 越しに行い、Ractor 版 (`RactorBackend`、Ractor へ `<<`) と Fiber 版 (engine 直接呼び出し) を差し替える。
- `Shared::CacheWrite` — NS RRset / 最終応答の cache-entry builder (SyncDriver / Iterator / FiberEngine 共通)。
- `Shared::TokenBucket` — per-client rate limit (旧 `Engines::Ractor::TokenBucket` を移設、Ractor 側は定数エイリアス)。

coalescing のメカニズムは Ractor (中央 Ractor) と Fiber (`Async::Condition`) で本質的に異なるため **抽出しない** (per-engine)。`ControlPlaneRactor` / `ractor/engine.rb` は Shared を呼ぶ薄いラッパ化し、既存挙動・テストを不変に保つ。

**関連**: Phase 3 spec §6.7、`lib/carbuncle/resolver/shared/{control_plane,cache_write,token_bucket}.rb`

### ADR-032: blocklist refresh = ローカルファイル再読込を両 Engine に配線

**背景**: §8.3.1 を規定していたが、実装はどの Engine も実 refresh を配線しておらず、`PolicyGateRactor` の `:reload`/`:periodic_tick` は現 snapshot の再ブロードキャストのみ (no-op) だった。

**決定**: refresh を **ローカル blocklist/allowlist ファイルの再読込 + `Pure::Policy.load` による snapshot 再構築 + アトミック差し替え**として両 Engine に実配線する (`Shared::PolicyRefresh.reload`、失敗時は直近 snapshot を保持する all-or-nothing)。`Config` に `policy_sources` / `policy_allowlist` / `policy_block_mode` を持たせて load 入力を replay する。RactorEngine は `PolicyGateRactor` の `:set_snapshot` 経路を実配線、FiberEngine は専用 Thread / 即時 `reload_policy` で `@policy_snapshot` を差し替える。

**スコープ外 (Phase 4+ へ送る)**: URL からの取得 (`Pure::Policy::Fetcher` / `FetchCache` / ETag / If-None-Match) と Config の URL ソース対応。§8.3.1 の HTTP コンディショナル取得部分は Phase 4+ で満たす。

**2026-11-02 訂正**: FiberEngine の「専用 Thread」は実装されておらず、`reload_policy` は呼ばれた fiber の上、つまりリアクタの上で読み込みとパースをしていた。数十 MB のリストならその間すべてのクエリが止まった。ファイルサイズの上限も無く、書き込み途中のファイルや巨大なファイルをそのまま読んだ (Phase 6 spec R-39)。`reload_policy` は読み込みとパースを `Thread` で行い、fiber はその `#value` を待つようにした (fiber scheduler はこの待ちでリアクタを止めない。GVL は共有するのでパース中は遅くなるが止まらない)。差し替えだけがリアクタで起きる。1 ファイルの上限を limits `policy_max_file_bytes` (既定 64 MiB) にし、超えたら `Pure::Policy::SourceTooLarge` で読み込み全体を失敗させる (起動時は起動しない、再読込では前の snapshot を残して `policy.reload_failed`)。書き込み途中のファイルを読ませない運用 (一時ファイルに書いて `rename`) は `docs/operations.md` に書いた。件数の急減を検出するガードは入れない (Phase 6 spec F-4)。RactorEngine は PolicyGate Ractor の中で読むので、上限だけを渡す。

**関連**: §8.3.1、Phase 3 spec §6.11、`lib/carbuncle/resolver/shared/policy_refresh.rb`、`test/shared/test_policy_refresh.rb`

---

### ADR-033: DNSSEC 検証 = 解決後の独立 `Pure::DNSSEC::Chain` 状態機械による top-down パス

**背景**: Phase 4 で DNSSEC 検証を 3 経路 (RactorEngine / FiberEngine / SyncDriver) に載せる。検証の orchestration をどこに置くか、鍵取得と crypto をどう分離するかを決める必要があった。

**決定**: 検証は `Pure::Iterative` ではなく**独立した `Pure::DNSSEC::Chain` 状態機械** (`next_action`/`apply_*`、`Pure::Iterative` と同じ関数型スタイル) に置き、各エンジンのドライバが**解決後の 2nd パス**として駆動する。Chain は trust anchor (root) から当該ゾーンまで top-down に DS→DNSKEY→answer を辿る。連鎖に要る DNS レコードの**取得はドライバが高レベル `[:fetch_rrset, qname, qtype]` effect (通常の再帰 resolve、検証内 fetch は入れ子検証なし) で行い**、**crypto は `[:verify, …]` effect** で担う。3 経路共有のロジックは `Shared::DnssecValidation` に集約し、各ドライバは `resolve_message` / `verify` callable を渡すだけにした。

**関連**: §4.4、§9.3.6、`lib/carbuncle/resolver/pure/dnssec/chain.rb`、`lib/carbuncle/resolver/shared/dnssec_validation.rb`

---

### ADR-034: Validator 粒度 = 1 RRset × DNSKEY 集合、KeyTrap 3 カウンタを消費

**背景**: KeyTrap (CVE-2023-50387) 対策の検証コスト上限をどの単位で数えるか。

**決定**: Validator (`Pure::DNSSEC.validate_rrset`) の粒度は **1 RRset × DNSKEY 集合**。鍵を順に試し `secure`/`bogus` を返す。KeyTrap の 3 カウンタ (Limits v0 の `dnssec_max_sig_verify`=32 / `dnssec_max_key_try`=4 / `nsec3_max_iterations`=150) を実際に消費する: `dnssec_max_key_try` は 1 RRset 内、`dnssec_max_sig_verify` は 1 解決全体 (`Budget` で横断計上、Chain も emit する verify 数を backstop として上限)、`nsec3_max_iterations` は NSEC3 ハッシュ計算。値は現状維持で値自体の ADR は不要。

**関連**: §9.3.6、`lib/carbuncle/resolver/pure/dnssec/validator.rb`、`lib/carbuncle/resolver/shared/limits.rb`、`test/fuzz/test_fuzz_dnssec.rb`

---

### ADR-035: サポート algorithm (8/10/13/14/15/16) / DS digest (2/4) と downgrade リスク受容

**背景**: 対応する DNSKEY algorithm / DS digest type を絞る必要がある。

**決定**: RFC 8624 の MUST/RECOMMENDED に限定し、algo **8/10/13/14/15/16**、DS digest **2/4** のみ検証する。それ以外は **insecure 扱い** (未署名とみなす) とし、algorithm downgrade を許すリスクは設計判断として受容する。**Ed448 (#16) は含める**が、実行時に OpenSSL の対応を `algorithm_supported?` で判定し、**未対応ビルドでは Ed448 を insecure フォールバック**にして docs に明記する。

**2026-11-02 訂正**: 実装は決定と逆に、未対応のアルゴリズムを bogus にしていた (`validate_rrset` が `:unsupported_algorithm` で bogus を返し、Chain も DS を対応の有無で選り分けていなかった)。RSASHA1 (5/7) だけで署名されたゾーンは SERVFAIL になっていた。設計レビュー (Phase 6 spec R-14) で判明し、DS RRset に対応する (algorithm, digest type) の DS が 1 つも無ければ insecure、あればそれだけで連鎖を組むように直した。あわせて、法が `dnssec_max_rsa_bits` (既定 4096) を超える RSA 鍵も未対応として扱う (Phase 6 spec B-8)。

**関連**: §4.4、`docs/dnssec.md`、`lib/carbuncle/resolver/pure/dnssec/validator.rb`

---

### ADR-036: trust anchor = `dnssec.trust_anchor` 設定時のみ有効、RFC 5011 管理状態を永続化

**背景**: trust anchor のソースと DNSSEC の ON/OFF、RFC 5011 自動更新の状態保持方法を決める。

**決定**: trust anchor は `dnssec.trust_anchor` (presentation 形式 DNSKEY/DS のファイルパス) で与える。**設定時のみ DNSSEC 検証が有効化**され、別 `enabled` フラグは持たない。IANA root anchor は同梱しない。RFC 5011 自動更新の管理状態は read-write の `dnssec.managed_keys_path` (既定は anchor 隣の `carbuncle-managed-keys.json`) に JSON で永続化し、再起動で hold-down 進捗を保持する。hold-down は add/remove とも 30 日、更新失敗時は直近成功 anchor を継続使用 + 警告ログ。

**2026-11-02 訂正**: RFC 5011 自動更新はエンジンに接続されていなかった。状態機械 `Pure::DNSSEC::ManagedKeys` (`bootstrap` / `update_zone` / `load` / `save`) は純粋層にあってテストも通るが、FiberEngine・RactorEngine・SyncDriver のどれも呼ばず、`managed_keys_path` は Config に入るだけで読み書きされない。trust anchor は起動時に `dnssec.trust_anchor` を 1 度読むだけで、root KSK のロールオーバーには追従しない。Phase 4 の Updates には「driver 接続 (root DNSKEY 定期取得→update→保存) は engine 配線 (項目 10) で実施」とあったが、項目 10 で配線したのは検証パスだけで、この接続は抜けたままチェックリストが完了扱いになっていた。2026-10-11 の root KSK ロールオーバー (KSK-2017 → KSK-2024、key tag 38696) のあとの設計レビューで判明した。KSK-2017 だけの anchor では署名付きゾーンがすべて SERVFAIL (EDE 9) になることを手元で再現したが、本番は Debian `dns-root-data` の `/usr/share/dns/root.key` (KSK-2024 を含む) を使っていて影響はなかった。当面は anchor ファイルの更新 + 再起動で追従する運用とする (`docs/dnssec.md`)。接続するときは次の 3 点に注意する: (1) `managed_keys_path` の既定は anchor の隣なので、anchor がパッケージ管理のディレクトリ (`/usr/share/dns/`) にあると書けない。(2) DS 形式の anchor は `bootstrap` で Valid にならず、最初に取得した DNSKEY が add-pending (30 日) に入るので、その間は検証できない。(3) `save` は `File.write` で直接上書きしており、途中でクラッシュすると壊れうる (ADR-064 でも指摘)。

**関連**: §4.4、`lib/carbuncle/resolver/pure/dnssec/trust_anchor.rb`、`lib/carbuncle/resolver/pure/dnssec/managed_keys.rb`、`lib/carbuncle/resolver/shared/config.rb`

---

### ADR-037: canonical RDATA は codec の `canonical_rdata(rr)` 再シリアライザ (RFC 4034 §6.2)

**背景**: RRSIG 検証に要る RFC 4034 §6.2 canonical 形式をどう得るか。

**決定**: パース済み RR 構造体から canonical RDATA を再生成する `Codec.canonical_rdata(rr)` を追加する。**RFC 6840 §5.1 の訂正を反映**し、NSEC の next domain name は小文字化せず、RRSIG の signer name は小文字化する (NS/CNAME/SOA/PTR/MX/SRV の embedded name は小文字化、DNSKEY/NSEC3/DS/TXT は名前を持たないので RDATA そのまま)。validator はこれで RRset の canonical wire 形を組んで署名検証する。

**関連**: §4.4、`lib/carbuncle/resolver/pure/wire/codec.rb`

---

### ADR-038: aggressive NSEC (RFC 8198) を検証済み範囲のローカル合成で実装

**背景**: 検証済み NSEC/NSEC3 を再利用して否認応答をローカル合成し、上流問い合わせ・遅延・プライバシー露出を減らす。

**決定**: RRSIG 検証済みの NSEC/NSEC3 を signer ゾーンごとに expiry 付きで保持する範囲 index store (`Pure::DNSSEC::AggressiveCache`、LRU 上限) を設け、cache miss 時に `Denial` 規則で NXDOMAIN/NODATA を合成する。完全一致の `Pure::Cache` を補完する。opt-out covering の NSEC3 では NXDOMAIN を合成しない (§5.2)。TTL は SOA.MINIMUM / 10800s 上限。エンジンの miss-path への consult/insert 配線は後続。

**関連**: §4.5、`lib/carbuncle/resolver/pure/dnssec/aggressive_cache.rb`、`lib/carbuncle/resolver/pure/dnssec/denial.rb`

---

### ADR-039: EDE (RFC 8914) は DNSSEC 理由コードのみ

**背景**: bogus/SERVFAIL 応答に失敗理由を載せる手段。

**決定**: Extended DNS Errors (RFC 8914) を `Edns.options` (option code 15、DATA = INFO-CODE 2 octets ‖ EXTRA-TEXT) で付与する。**DNSSEC 理由コードのみ**: 6 (DNSSEC Bogus) を基本に、判明時は 7 (Signature Expired) / 8 (Not Yet Valid) / 9 (DNSKEY Missing) / 10 (RRSIGs Missing)。denylist ブロック等 DNSSEC 以外の EDE は本 Phase 対象外。

**関連**: §9.3.6、`lib/carbuncle/resolver/pure/dnssec/ede.rb`

---

### ADR-040: CD/AD/DO は RFC 標準

**背景**: DNSSEC 関連ヘッダビットの扱いを RFC 準拠で確定する。

**決定**: `dnssec.trust_anchor` 設定時は**メイン解決・検証 fetch とも全上流クエリで DO=1** を立てる (RRSIG/NSEC/DNSKEY を持ち帰らせる)。DO に関係なく**常に検証**し、`bogus` は誰に対しても **SERVFAIL** (非-DO クライアントも保護、fail closed)。**AD** は `secure` かつクライアントクエリの DO=1 または AD=1 のときのみ立てる。**CD=1** なら検証をスキップして素通し (`dnssec_state=indeterminate`・AD なし)。`secure` のみ cache し、`bogus`/`indeterminate` は cache しない。

**2026-11-02 訂正**: 「`secure` のみ cache し、`bogus`/`indeterminate` は cache しない」は実装されていなかった。状態機械の `:done` で検証より前に `dnssec_state: :indeterminate` のまま回答キャッシュに書き、ヒットのたびに検証し直していた (ADR-043)。改竄データが insecure で通る穴 (ADR-067) と組み合わさると、TTL のあいだ改竄データが配られた。ADR-069 で、検証の後に判定結果付きで書くように改め、方針も「secure と認証済み insecure を cache し、bogus は 60 秒の bad cache (FiberEngine)」に変えた。

**関連**: §4.5、§9.3.6、`lib/carbuncle/resolver/pure/dnssec/response.rb`、`lib/carbuncle/resolver/pure/iterative/state_machine.rb`

---

### ADR-041: DNSSEC 保護率の集計は in-memory per-hour タリー (partition から SUM しない)

**背景**: 運用者が「どれだけのクエリが DNSSEC で保護されたか」を後から確認できるよう、`stats_hourly` / `stats_hourly_by_engine` に `dnssec_state` 別件数 (`dnssec_secure` / `dnssec_insecure` / `dnssec_bogus` / `dnssec_indeterminate`) を永続記録したい。だが既定の `query_log=blocked_only` では `decision=allow` 行が `queries_*` に保存されず (ADR-026 / Phase 2 §6.1)、DNSSEC で守る対象 (allow) がまさに欠落するため、partition を SUM する従来の rollup では DNSSEC 件数が常に 0 になる。

**決定**: per-hour の DNSSEC タリーを **DB を所有するスレッド/Ractor と同じ場所** (FiberEngine は writer Thread の `@dnssec_by_hour`、RactorEngine は TelemetryRactor の `dnssec_by_hour`) に in-memory で持ち、rollup 時に `rollup_hour(extra_dnssec:)` へ渡して 4 列へ直接書く。**`queries_*` からは dnssec を一切 SUM しない**。観測は両 listener が row 構築直後・`blocked_only` スキップ判定とは独立に emit し (allow も含め全件)、`ON CONFLICT` で REPLACE (既存 total/blocked/cached と同じ)。closed-hour finalize 後にその hour のタリーを破棄してメモリを bound。DB telemetry 無効時は観測を破棄する (RactorEngine は relay target が無ければ捨て、FiberEngine は `@queue` nil で no-op) ことで無制限増加を防ぐ。`stats_hourly_by_engine` では rollup を実行した engine にタリー全量を帰属 (他 engine 行は 0)、`extra_total` の帰属と同じ近似。

**secure% の分母**: `carbuncle-telemetry` が出す `secure%` の分母 (`evaluated`) は **4 状態すべての和** (`indeterminate` も含む)。検証未到達 (`indeterminate`) を分母から外した比率が要るときは 4 件数から読み手が計算する。`evaluated=0` は `n/a` (JSON `null`)。

**許容した制限**: in-memory タリーは再起動で揮発するため、**進行中 (provisional) hour の DNSSEC 件数は再起動で部分喪失する** (closed hour は確定済みで安定)。allow が永続化されない `blocked_only` では本質的に不可避なので許容する。未知の `dnssec_state` 値は列にマップせず無視し (contract v1 のまま吸収)、必要になれば additive 列追加で別タスク対応。

**2026-11-02 訂正**: `blocked_only` の許可クエリは「`stats_hourly.total` にのみ反映される」(`docs/telemetry-schema.md`、`TelemetryWriter.skip_for_blocked_only?` のコメント) はずだったが、どちらのエンジンも `rollup_hour` に `extra_total` を渡しておらず、`total` / `cached` / `avg_latency_ms` は blocked 行だけから計算されていた (ブロック率がほぼ 100% に見えた、Phase 6 spec R-33)。この ADR と同じ形のタリー (Fiber は writer Thread の `@skipped_by_hour`、Ractor は TelemetryRactor の `skipped_by_hour`、件数・キャッシュヒット件数・遅延の合計) を持ち、`rollup_hour(extra_total:, extra_cached:, extra_latency_sum_ms:)` で足すようにした (F-1)。`avg_latency_ms` は `AVG` をやめ、partition の `SUM(latency_ms)` とタリーの合計を全件数で割る。`query_log: full` では許可行も partition に入るのでタリーは持たない。

**関連**: ADR-024 (rollup タイマー / provisional)、ADR-026 (sqlite writer Thread 所有)、ADR-040 (検証と dnssec_state)、`control/schema/README.md` §4.7、`docs/telemetry-schema.md`

---

### ADR-042: 上流 TC=1 → TCP フォールバック (pure 層で検出・effect で TCP 再送)

**背景**: 上流クエリは EDNS バッファ 1232 を広告するが、DNSSEC 応答 (特に DNSKEY RRset や RRSIG 付き RRset) は 1232 バイトを普通に超える。権威は TC=1 (truncated) で切り詰めた応答を返すが、`Pure::Iterative.apply_response` は `msg.header.tc` を見ておらず、各ドライバの `udp_send_recv` は `recvfrom(4096)` のみで TCP フォールバックが無かった。結果、検証チェーンが `Chain.start` の `no_rrsig → insecure` に全件落ち、DNSSEC 検証が実質機能していなかった (本番で全件 insecure、`dnssec-failed.org` が SERVFAIL にならない)。RFC 1035 §4.2.1 / RFC 7766 は TC=1 応答を TCP で再試行することを要求する。

**決定**: TC 検出を **pure 層 (state machine)** に置き、TCP 送受信は **各ドライバの effect 実行** とする (既存の pure/effect 分離に準拠)。

- `apply_response` が TXID / 質問 / 0x20 検証を通過した応答について `msg.header.tc == 1` のとき、**同一 packet (同一 TXID・同一 expected_case) を同一サーバへ TCP で再送**する状態へ遷移する。`state.pending` に `transport: :tcp` を足して `phase: :need_query` に戻すだけ (TXID/expected_case は不変なので TCP 応答も検証を通る)。
- `:query_ns` action に第 4 要素 transport (`:udp` 既定 / `:tcp`) を追加。ドライバが振り分ける。
- ループ防止は `state.pending[:transport] != :tcp`。`apply_random_bytes` が次サーバ用に pending を udp で組み直すため、新クエリでは自動的に udp に戻る。TCP 応答がさらに TC=1 の異常系では二度目はフォールバックせず通常処理 (空なら `retry_or_fallback` で次サーバ)。
- TCP I/O は inbound listener と同じ DNS-over-TCP 2 byte 長プレフィックス framing を流用。失敗 (接続不可・タイムアウト・短絡 EOF) は `nil` → `retry_or_fallback` で次サーバ (udp)。タイムアウトは `limits.upstream_timeout_ms` を流用。
- **全応答に適用** (dnssec で gate しない): 大きな非 DNSSEC 応答 (多数 A・大きな NS/TXT) の切り詰めも一様に救済する。DS/DNSKEY の副解決 (`finalize_dnssec` の `resolve_message`) も同じ `:query_ns` を通るため、大きい DNSKEY RRset が TCP で取得でき、これが DNSSEC 検証復旧の実効点。
- 観測: fiber / ractor は `queries_tcp_fallback` カウンタを TCP 発火時に +1 (control-plane stats / dump に露出)。reference はカウンタ無し。

**根拠**: TC 判定を pure 層に集約することでソケット無しでユニットテスト可能、3 ドライバで重複しない、referral / NODATA / sidequery を含む全応答に一様に効く。

**スコープ外 (別タスク)**: 応答→クライアント方向の TC/truncate (resolver が返す応答を EDNS udp_size 超過時に truncate して tc:1 を立てる処理) は未実装 (`codec.rb` `estimate_size` 未使用、`response_skeleton` tc:0 固定)。本 ADR は上流方向のみ。

**2026-11-02 訂正**: 「別タスク」のまま、クライアントへの UDP 応答はクライアントの EDNS バッファを見ずに丸ごと送られていた。EDNS を付けない (512 バイトの) クライアントにも 512 を超える応答を TC=0 で送っていたので、512 バイトで読むクライアントには途中で切れたデータグラムが届き、TC が無いので TCP で取り直すきっかけも無かった。フォワーダも上流の TC=1 を TC=0 に書き換えてキャッシュしていた (Phase 6 spec R-21)。ADR-071 で、3 エンジンの UDP 送信箇所で切り詰めるようにした。

**関連**: ADR-040 (DNSSEC 検証 / dnssec_state)、ADR-041 (DNSSEC telemetry)、`pure/iterative/state_machine.rb`、`engines/{fiber,ractor}/iterator.rb`、`reference/sync_driver.rb`

---

### ADR-043: 反復解決の DNSSEC レコード保持 + DS は親ゾーンから取得

**背景**: 本番で `dnssec.trust_anchor` 設定済み + Knot ライクな上流があっても、`carbuncle-telemetry` が全クエリを `insecure` と報告し、`dnssec-failed.org` が SERVFAIL にならない。手動 E2E と純粋層調査の結果、**1 つのバグ類型（`Pure::Iterative.rr_type` の DnssecRR 欠落）+ `finalize_*` のハードフィルタ + DS クエリの誤ルーティング**が、6 つのカスケード失敗を起こしていた:

1. **正答 RRSIG 剥奪**: `apply_response` の `matching = msg.answers.select { rr_type==qtype }` が RRSIG (rr_type→0 ≠ qtype) を除外 → `finalize_answer` が RRSIG 無し応答を組み立て → `DnssecValidation.build_chain` の `rrset.rrsigs.empty? → :insecure` で全件 insecure。
2. **DS/DNSKEY 副解決失敗**: `finalize_dnssec` の `resolve_message` lambda が同じ `apply_response` を通り、サブクエリ qtype=43 (DS) / 48 (DNSKEY) と DnssecRR::DS/DNSKEY の rr_type=0 のミスマッチで `:empty_response` → 最終 `:fail :servfail` → Chain は `Fetch(nil, nil)` を受け bogus 判定。
3. **NXDOMAIN/NODATA NSEC 剥奪**: `finalize_nx/nodata` の `msg.authority.select { SOA }` が NSEC/NSEC3/RRSIG を破棄 → `denial_rrsets` 空 → `build_chain` 否認分岐も `:insecure`。
4. **Aggressive NSEC 飢餓**: `dv.aggressive_insert` が（剥奪済みの）iterator 応答から `denial_rrsets` を読み常に空 → RFC 8198 キャッシュが永久に空。
5. **キャッシュ書き込み/読み込み**: `CacheWrite.answer_entry` が `response.answers` のみ rdata に格納し `rrsig: nil` ハードコード、`build_response_from_cache` も `entry.rrsig` 未使用 → 上 5 つを直しても hit で再剥奪。
6. **クライアント出力**: 修正後は state.final に RRSIG が乗るが、コーデックは全 RR を盲目的にエンコードし DO bit フィルタが存在しない → 非 DO クライアントに DNSSEC バイトが漏れ RFC 4035 §3.2.1 違反。

加えて、production 上で本修正だけでは検証が成立しないことが手動 E2E で判明: **DS クエリが子ゾーン (delegation 先) に送られていた**。RFC 4035 §2.4 / §5.2 に従って親ゾーンに送る必要があるが、`Pure::Iterative` がそれを意識していなかった (代わりに `Cache.closest_delegation(qname)` が子の delegation を返していた)。

**決定**:
- **`Wire.rr_type(rr)` を `pure/wire/rr_type.rb` に共有化** (全 `Wire::RR::*` + `Wire::DnssecRR::*` + `RR::Unknown` を網羅)。`Pure::Iterative.rr_type` と `DnssecValidation.rr_type` は delegate。テストスタブ (`StubAuthoritative#rr_type_matches?`) もこの共有実装を使う (rr_type 重複 4 箇所目を根絶)。
- **`finalize_answer/nx/nodata` を `state.dnssec` ゲートで外科的保持** — DNSSEC ON のときだけ RRSIG (type_covered ∈ {qtype, CNAME}) と否認 NSEC/NSEC3 + RRSIG を残す。OFF は今日のバイト同一動作。
- **DS クエリの親ゾーン経路**: `next_action :need_delegation` で qtype==DS の場合、parent name (leftmost label を除いた suffix) で `[:delegation_lookup, parent]` を発行。これで DS / example. の delegation lookup は `.` (または上位の cached delegation) を返し、クエリは親 NS に届く。
- **`Cache::Entry.rrsig` フィールドの意味を再定義** (現状未使用) — DNSSEC 補助レコードの配列 (positive では Array<RRSIG>、negative では NSEC/NSEC3/RRSIG 混在)。`cache_write.answer_entry` が positive で RRSIG を、negative で NSEC/NSEC3/RRSIG を rrsig に隔離 (rdata は今日通り「型付き RR」のみ)。`build_response_from_cache` が rrsig を復元して 2nd パス検証が cache hit でも成立。`dnssec_state` は `:indeterminate` のままで、cache hit 毎に再検証 (CPU のみ・ネットワーク不要)。
- **`DnssecValidation.apply` を DO bit フィルタの単一チョークポイント**にする。`client_query.edns&.do_flag` が無いとき、answers/authority/additional から `Wire::DnssecRR::*` を strip し header の an/ns/ar count を recompute (EDNS OPT は別フィールドなので不変)。CD=1 でも DO=1 なら RRSIG 通過 (CD は検証を切るが可視性は DO で制御)。
  - **2026-08-11 訂正**: 当初この条件を「DO=1 **または** クエリの AD=1」とし RFC 6840 §5.9 を根拠に挙げていたが、§5.9 は CD ビットの節で無関係、かつ §5.7 は AD=1 を「DO で DNSSEC データを要求することなく AD ビットを理解していると示す signal」と定義しており、レコードの同梱は要求しない。可視性の根拠は RFC 4035 §3.2.1 の DO のみが正しい。`dig`/`kdig` が既定で `AD=1 DO=0` を送るため、本番の DoT リスナ確認中に非 DO クライアントへ RRSIG が漏れているのを発見して訂正した。AD **ビットを立てる**条件は `secure` かつ (DO=1 または AD=1) のままで正しい (§5.8、`DNSSEC::Response.ad_bit?`)。
- **DNSSEC 副解決 (DS/DNSKEY) は QNAME minimization を無効化**して呼ぶ。サブクエリは「(name, type) の権威応答が欲しい」という性質なので、QMin の中間 NS プローブは目的に反する。fiber/ractor の `run_state_machine` に `qname_minimization:` パラメータを追加し、resolve_message lambda から `false` を渡す (SyncDriver の resolve_internal は既にこれ)。

**許容した制限**:
- RRSIG `expiration` での `entry.ttl` cap 未対応 (実出り時に別タスク)。
- CNAME 複数ホップの per-hop RRSIG 保持なし: `finalize_answer` は `name == state.qname` (= 最終ホップの owner) の RRSIG だけ拾う。Chain は最終回答を検証する設計のため実害は限定的。state 拡張 + `follow_cname` 改修が要るため別タスク。
  - **2026-11-02 訂正**: 「Chain は最終回答を検証する設計のため実害は限定的」は誤りだった。検証側の `answer_rrset` は元の qname に qtype の RRset が無いと CNAME を選び、その CNAME の RRSIG はここで捨てられているので、CNAME を経由した応答は常に insecure になり、最終の RRset はどの経路でも検証されていなかった。ADR-068 でホップごとに検証するようにした。
- `dnssec_state` の `:secure`/`:insecure` キャッシュ最適化なし (現状 hit 毎再検証で正しさは確保)。
- FiberEngine の QMin と多段 delegation の signed stub との相互作用は本タスク範囲外 (E2E テストは skip; SyncDriver E2E でカバー)。

**関連**: ADR-040 (DNSSEC 検証 / AD ビット)、ADR-041 (DNSSEC telemetry)、ADR-042 (TC=1→TCP フォールバック)、`Pure::Iterative.apply_response` / `delegation_qname`、`Shared::DnssecValidation`、`Shared::CacheWrite`、`Pure::Cache::Entry`、`test/support/dnssec_signer.rb`、`test/support/smart_driver.rb#build_signed_stub`。

### ADR-044: フォワーディングモード導入 (iterative と共存する opt-in / Phase 5 DoT)

**背景**: 既存リゾルバは純粋反復解決のみで `upstream:` 設定キーは未実装。Phase 5 の DoT (RFC 7858) は upstream 経路の盗聴に対するプライバシー対策が目的で、その実用形態は権威への ADoT (実デプロイ皆無) ではなく設定上流への転送 (stub→recursive over TLS)。よって carbuncle に転送モードを新設する必要がある。

**2026-09-25 訂正**: 「権威への ADoT は実デプロイ皆無」は、この ADR を書いた時点 (2026-06) で既に誤りだった。RFC 9539 (unilateral opportunistic な権威向け暗号化) は 2024-02 に出ており、Google Public DNS は 2024-03 に RFC 9539 に沿った ADoT を運用していると公表している (Google Online Security Blog "Google Public DNS's approach to fight against cache poisoning attacks"。外向きトラフィックの約 6%)。転送モードを先に作った結論は変わらない — 設定した上流への DoT は ADoT と別の用途で、ADoT は相手の対応次第でしか効かない。権威向けは ADR-061 で iterative モードに追加した。

**決定**: `upstream.mode: forwarding` を opt-in で追加 (既定 `iterative`)。フォワーディングは `Pure::Iterative` の state machine を**経由しない** — 委譲ウォーク (zone cut / QMin / glue / sidequery) 専用の state machine に退化クエリを通すのは不適切なため。各 Iterator の `handle`/`handle_request` の層構造 (1 formerr → 2 policy → 3 aggressive NSEC → 4 解決 → 5 finalize_dnssec → 6 encode) のうち **step 4 のみ** を `run_forwarder` に差し替え、policy/cache/DNSSEC/telemetry のラッパは共有。クライアントキーの cache 参照 + coalescing は step 4 の内部にあるため、`run_forwarder` は各エンジンの cache coalescing プリミティブ (Fiber::Cache の lookup/resolve/fail、CacheRactor の :get/:put/:iterate_failed) を run_state_machine と共有して実装。`Shared::ForwarderPool` が上流の順次試行 + フォールバックを担う。`Pure::Forwarding.build_query`/`parse_response`/`relay_response`/`response_from_entry` が純粋なパケット組み立て・照合・応答再構築を担当。応答ヘッダは id=client・qr=1・ra=1・aa=0・ad=0 (ON 時は finalize が AD 設定) で上流の rcode/セクションを伝送。

**関連**: `Pure::Forwarding`、`Shared::ForwarderPool`、各エンジンの `run_forwarder`、`Shared::Config::Upstream`/`Forwarder`、ADR-045〜048。

### ADR-045: DoT トランスポートと接続再利用 (RFC 7858 §3.4)

**背景**: DoT は DNS-over-TCP と同じ 2 byte 長フレーミングを TLS 上に流す。毎クエリ新規 TLS ハンドシェイクは高コストで、RFC 7858 §3.4 は接続再利用を推奨。一方 `SSLSocket`/`SSLContext` は Ractor 跨ぎ共有できない。

**決定**: `tls_send_recv(forwarder, packet, timeout_ms)` を TCP 経路の派生として実装 (フレーミング・read_n 流用、`Shared::Tls` でコンテキスト生成)。接続プールは **Fiber は engine 単位** ((address,port) 毎に `Async::Semaphore` で `dot_max_conns_per_upstream` 接続・1 接続 1 in-flight・idle 失効、pipelining なし)、**Ractor は v1 では毎クエリ新規接続** (Iterator-Ractor ローカルプールは fast-follow)。`SSLContext`/`SSLSocket` は各エンジンの正しい隔離コンテキスト内 (Fiber は Engine、Ractor は spawn ブロック/Iterator 内) で生成。idle timeout / per-upstream 接続上限を `Shared::Limits` の `dot_*` フィールドに追加。

**許容した制限**: Ractor 接続プールと SSLContext キャッシュは fast-follow (v1 は毎クエリ新規)。TLS pipelining は未対応。

**2026-11-02 訂正**: プールの空き待ち (`Async::Semaphore#acquire`) に期限が無かった。上流 2 接続が応答待ちで埋まると、待ち行列が解決全体の期限の外で伸び、ADoT も Do53 に落ちずに待ち続けた (Phase 6 spec R-25)。`DotPool#query` の `acquire_timeout:` (既定は `query_timeout_ms`) で打ち切り、`:pool_timeout` を返す。フォワーディングは次のフォワーダへ、ADoT は Do53 に落とす (probe は待ち行列に戻す)。接続数 2 は変えない (ADR-072)。

**関連**: `Shared::Tls`、各エンジンの `tls_send_recv`、`Shared::Limits` の `dot_handshake_timeout_ms`/`dot_idle_timeout_ms`/`dot_max_conns_per_upstream` 他。**Ractor 注意点**: `OpenSSL::Digest::SHA256.digest` は非共有 Proc で子 Ractor で raise するため `Shared::Tls.verify_spki` は `OpenSSL::Digest.new("SHA256")` を使う (`X509::Certificate#public_key`/`to_der`・SSL handshake・`verify_certificate_identity` は Ractor 安全)。

**2026-09-25 訂正 (Fiber)**: 実装には 2 つの誤りがあった。(1) 応答の読み取り (`ssl_read_n`) が **EOF と timeout をどちらも `nil`** で返していたため、プールに残したアイドル接続を上流が閉じていると、次のクエリはその接続で EOF を読み、「クエリ失敗」として次の forwarder へ移っていた。本来は張り直せば済む。(2) `dot_handshake_timeout_ms` は Limits に定義されていたが**どこからも読まれておらず**、ハンドシェイクは実際には `upstream_timeout_ms` (1500) で打ち切られていた。ADoT spec (RFC 9539) の準備で `Engines::Fiber::DotPool` にプールを切り出す際に両方を直した: 読み取り結果を `:eof` / `:timeout` で区別し、**プールから取った接続の EOF は新しい接続で 1 回だけやり直す** (新しい接続での EOF は失敗)。connect + ハンドシェイクは `dot_handshake_timeout_ms`、クエリの読み書きは `upstream_timeout_ms` で縛る。`DotPool#query` は `Result` を返し、イベントとカウンタは呼び出し側が出す (発火するイベント名と payload は従来どおり)。Ractor / SyncDriver は毎クエリ新規接続なので (1) の影響は無く、(2) は未修正のまま (`upstream_timeout_ms` で縛る)。

### ADR-046: DoT 上流の TLS 認証プロファイル (Strict / Opportunistic)

**背景**: RFC 7858 §4.2 は authentication domain name (SNI + 証明書検証) と SPKI pinset の 2 種の認証を規定。盗聴対策が目的なので TLS 失敗時の平文フォールバックは不可。

**決定**: 既定 **Strict**。`auth_name` のみ → PKIX チェーン検証 (`VERIFY_PEER`) + ホスト名一致、CA はシステムストア + forwarder 毎任意 `ca_file`。`spki_pins` のみ → SPKI (SubjectPublicKeyInfo DER の SHA-256 を base64) pin 一致のみ (self-signed 上流可)。両方指定 → **AND**。`opportunistic` → `VERIFY_NONE` 暗号化のみ。TLS 最低 1.2 (1.3 優先、上限未設定)、renegotiation 無効化、SNI=auth_name。**失敗時は平文に落とさず次の forwarder → 全滅で SERVFAIL**。各 forwarder は IP リテラル address 必須・port 既定 853・strict は auth_name か spki_pins 必須。ForwarderPool のフォールバックは接続/TLS/timeout/不正応答のみで、上流が返した SERVFAIL/REFUSED/NXDOMAIN は有効応答として返す。各 forwarder は 1 回試行 (リトライなし)・ステートレス (毎クエリ forwarders[0] から)。

**関連**: `Shared::Tls.build_client_context`/`verify_peer!`/`verify_spki`、`Shared::ForwarderPool`、`Shared::Config::Forwarder`。

### ADR-047: DoT リスナ (inbound、TLS-on-accept)

**背景**: スタブクライアントから 853/TLS でクエリを受ける需要。既存 TCP リスナの TLS ラップだが、Ractor (直列) と Fiber (接続ごと fiber) でリスナ構造が非対称。

**決定**: `listen.dot` (host:port 配列) + `listen.tls.{cert_path,key_path}` (全 dot リスナ共通の単一ブロック) を追加し transport `:dot` として既存パイプラインに接続。サーバ証明書は**起動時に一度ロード** (更新は再起動、control-plane hot-reload は将来課題)。ALPN `"dot"` を広告するが必須にしない、mTLS なし。**Fiber** は per-connection fiber 内で `SSLSocket#accept` (cooperative、slow handshake が accept ループを止めない)。**Ractor** は spawn ブロック内で `SSLContext` 生成し accept 後に非ブロッキング handshake (deadline 付き)、`conn` を SSLSocket に差し替えて既存 send_back/close を流用。`dot_listener_handshake_timeout_ms`・`dot_max_concurrent_handshakes`・`dot_max_connections` で slow-handshake DoS を緩和 (§9.3.5 再評価)。~~リスナは 1 接続 1 クエリ (既存 TCP と同様、pipelining なし)。~~ **← ADR-049 で撤回。この 1 接続 1 クエリが接続を再利用するクライアントを壊していた。**

**関連**: 各エンジンの listener、`Shared::Tls.build_server_context`、`Shared::Config` の `build_dot_tls`/`build_listen_specs`。

### ADR-048: フォワーディング時 DNSSEC は CD=1 上流取得 + ローカル検証

**背景**: 転送でも fail-closed のローカル DNSSEC 検証 (Phase 4 の資産) を維持したい。

**決定**: dnssec ON (trust anchor あり) のとき上流へ `DO=1, CD=1` で問い合わせ (上流の検証を抑止し RRSIG を受領)、`Shared::DnssecValidation` で既存 Phase 4 検証を実行。`cd_passthrough?` は client の CD を見るため upstream CD=1 でも client CD=0 ならローカル検証が走る。DS/DNSKEY サブ解決 (`resolve_message` ラムダ) も `run_forwarder` に統一 (cache されかつ coalescing、一貫性とプライバシー)。dnssec OFF のときは DO/CD を client から passthrough し AD はクリア。bogus → SERVFAIL (fail-closed) は `DnssecValidation` が自動。`relay_response` は RRSIG を保持し、非 DO クライアント向けの strip は既存 `DnssecValidation.apply` が担う。

**関連**: ADR-040 (AD/CD/DO)、ADR-043 (DNSSEC レコード保持)、`Shared::DnssecValidation`、各エンジンの `finalize_dnssec`、`Pure::Forwarding.build_query`/`relay_response`。

### ADR-049: ストリームリスナは接続を持続させる (ADR-047 の「1 接続 1 クエリ」を撤回)

**背景**: 本番 (vanadium) の DoT リスナに systemd-resolved を向けたところ名前解決が全滅する一方、同じホストからの `kdig +tls` は成功する、という非対称が出た。原因は ADR-047 が明示的に選んだ「1 接続 1 クエリ」で、`respond_dot` / `respond_tcp` (Fiber)・listener ワーカーの `ensure` (Ractor) が 1 応答ごとに接続を閉じていた。`kdig` は 1 クエリで自分から閉じるため素通りし、接続を再利用するクライアント (systemd-resolved、stubby、Android のプライベート DNS) だけが壊れる。RFC 7858 §3.4 は「clients and servers SHOULD NOT immediately close a connection after each response」と明記しており、TLS ハンドシェイクの成立自体を接続維持の意思表示とみなす。RFC 7766 §6.2.3 も同様。テストが「接続を張り直して 2 回」しか見ておらず (`test_dot_listener_serves_repeated_connections`)、平文 TCP リスナには E2E が 1 本も無かったため気づけなかった。

**決定**: DoT と平文 TCP の両リスナを**接続ごとのフレームループ**にする。閉じるのは (a) EOF / peer 切断、(b) idle 超過、(c) 不正フレーム・デコード失敗・レートリミット超過、のいずれか。idle 上限は新 limits `dot_listener_idle_timeout_ms` (既定 30000) と `tcp_listener_idle_timeout_ms` (既定 10000) — DoT が長いのはハンドシェイク再実行のコストが高いため。1 メッセージの読み取り上限は従来どおり `dot_listener_handshake_timeout_ms` で別に縛り、半端なフレームが idle 窓いっぱい居座れないようにする。SSLSocket は復号済みバイトを内部バッファに持つため、raw io を select する前に `pending` を見る (見ないとパイプラインされたクエリが idle 満了まで放置される)。Ractor 側は accept したストリーム接続を `live` としてワーカーループの次周回に持ち越す形にし、応答を返せた場合だけ持ち越す (途中の `next` は従来どおり閉じる)。応答は逐次 (read → resolve → write の繰り返し) で、out-of-order のパイプライン応答は未対応 — systemd-resolved を含む実クライアントは逐次でも動作する。

**許容した制限**:
- Ractor は接続を保持する間そのワーカーが占有される。`workers_per_listener` の既定が `nprocessors * 4` なので実用上は足りるが、`dot_max_connections` (512) とは桁が合っていない。両者の整合は別タスク。
- `dot_max_concurrent_handshakes` / `dot_max_connections` は現状どちらのエンジンでも未強制 (limits に値があるだけ)。接続が長生きするようになったぶん強制の必要性は上がった。別タスク。**→ `dot_max_connections` は ADR-052 で強制済み。`dot_max_concurrent_handshakes` は未強制のまま。**
- out-of-order パイプライン応答は未実装。

**実測 (2026-08、本番 vanadium / クライアントは boron の systemd-resolved)**: ADR-051 のカウンタで接続あたりのクエリ数を測ったところ、`dot_listener_idle_timeout_ms = 30000` で 364 queries / 101 conns = **3.6 per conn**、これを 120000 に上げて 24 時間測っても 1335 queries / 436 conns = **3.1 per conn** で改善しなかった。**先に接続を閉じているのはクライアント側**であり、carbuncle の idle 上限は律速要因ではない。よって既定 30000 を据え置く (効果が無いまま保持時間だけ延ばすと `dot_max_connections` の枯渇を早める)。3〜4 という値は resolved がクエリのバーストごとに張り直していることを示す — ADR-049 以前は定義上 1.0 だったので再ハンドシェイクは 3 分の 1 になっており、ここから先はクライアント側の設定でしか詰められない。同期間の `dot_listener_handshake_fail` は 0 で、リスナ自体は安定稼働。詳細は `docs/dot.md`「idle timeout は延ばしても効かない」。

**2026-11-02 訂正**: 「両リスナ」は Fiber と Ractor のエンジンだけで、正しさの基準 (oracle) である SyncDriver の `handle_tcp` は 1 クエリで接続を閉じたままだった。conformance は接続を張り直していたので、この差は出なかった (Phase 6 spec R-32)。SyncDriver は 1 スレッドの `IO.select` ループに開いている接続も加え、揃ったフレームから 1 件ずつ答える。閉じる条件はエンジンと同じで、無通信は `tcp_listener_idle_timeout_ms`、フレームの残りと応答の書き込みは `tcp_listener_read_timeout_ms` (ADR-053 訂正)、上限は `tcp_max_connections`。`test/engines/conformance/test_tcp_persistent.rb` が 3 エンジンで 1 接続 2 クエリ (順次と 1 回の書き込みに 2 フレーム) を確かめる。

**関連**: ADR-045 (上流側の接続再利用 — こちらは最初から pool で保持していた)、ADR-047 (撤回対象)、ADR-051 (この実測を可能にしたカウンタ)、各エンジンの listener、`test/engines/fiber/test_tcp_listener_e2e.rb` (新規)。

### ADR-050: DoT リスナはフルチェーンを提示する

**背景**: ADR-049 の修正を入れても systemd-resolved が繋がらず、`listener.dot_handshake_fail` に `Errno::ECONNRESET` (`SSL_accept` 中) が並んだ。`Shared::Tls.build_server_context` が `OpenSSL::X509::Certificate.new(File.read(cert_path))` で証明書を読んでおり、これは **PEM ファイルの最初の 1 ブロックしか解析しない**。`tailscale cert` / certbot の fullchain (本番の `/etc/carbuncle/cert.pem` は 4 枚) を渡してもリーフ 1 枚しか送らず、`extra_chain_cert` も未設定だった。中間証明書を持たない検証クライアントはルートまでの経路を作れず、ハンドシェイク途中で接続を切る (`openssl s_client` では `Verify return code: 21 (unable to verify the first certificate)`)。テストの fixture が自己署名 1 枚 (チェーン不要) だったため検出できなかった。

**決定**: `build_server_context` は PEM 内の全証明書を読み、先頭を `ctx.cert`、残りを `ctx.extra_chain_cert` に設定する。加えて**任意の `listen.tls.chain_path`** を新設し、中間証明書を別ファイルで持つ配置 (certbot の `cert.pem` + `chain.pem`、チェーンを別送する CA) にも対応する。両方に中間が入っていても、リーフと重複を除いたうえで連結するので `cert_path` と `chain_path` に同じフルチェーンを指しても二重送信にならない。証明書が 1 枚も無ければ `ArgumentError` で即座に落とす (従来は OpenSSL の分かりにくい `no start line` が出ていた)。テストには root → intermediate → leaf の 3 段 fixture (`TlsFixtures.ca_chain`) を追加し、**クライアントが root だけを信頼する** E2E で「中間証明書を送らないと繋がらない」ことを実証する。

暗黙のフルチェーン分解を残したのは、ACME クライアントの出力をそのまま置ける形が事故を減らすため (nginx / haproxy と同じ流儀)。`chain_path` は分割配置のための明示手段として併設する。

**教訓**: 検証しないクライアント (`kdig +tls`、`dig +tls`) は TLS の設定ミスを一切検出しない。DoT の疎通確認は `openssl s_client -verify_return_error` か、実際に検証するクライアントで行うこと。ADR-049 と本 ADR はどちらも「kdig では通るが実クライアントでは通らない」という同じ形をしていた。

**関連**: ADR-046 (上流側の認証プロファイル)、ADR-047、`Shared::Tls.build_server_context`/`pem_chain`、`test/shared/test_tls_context.rb`、`test/support/tls_fixtures.rb`。

### ADR-052: `dot_max_connections` の強制 (FiberEngine)

**背景**: `dot_max_connections` (既定 512) は ADR-047 で limits に置かれたが、どちらのエンジンでも読まれていない飾りだった。ADR-047 の「1 接続 1 クエリ」時代は、accept した接続が応答直後に閉じるため fiber も fd も自然に解放され、実害が小さかった。ADR-049 で接続が持続するようになった時点でこの前提は崩れ、**接続を開いて黙るだけで fiber と fd を無制限に確保できる**状態になっていた。ADR-049 自身が積み残しとして記録していたもの。

**決定**: FiberEngine の DoT accept 経路で強制する。上限到達中の新規接続は **TLS ハンドシェイクの前に close** する — capacity 一杯でハンドシェイクに CPU を払うのは無駄で、早く断るほうが flood に対して有効。したがって数える量は「accept 済みでまだ閉じていない接続」であり、ハンドシェイク進行中のものも含む (`docs/dot.md` に明記)。カウンタは listener インスタンスごとの素の Integer — fiber エンジンは単一リアクタスレッドなのでロック不要。増加は accept 時、減少は `respond_dot` の `ensure`。

断ったことを黙って隠さないため、`listener.dot_conn_refused` (**`warn`**) と層 2 カウンタ `dot_listener_conn_refused` を同時に出す。ハンドシェイク失敗 (`info`、スキャナ由来のノイズが混ざる) と違い、これは**正当なクライアントを拒否している**ので警告レベルが適切。`carbuncle-telemetry` の `DoT in:` 行にも 0 でないときだけ `REFUSED n` を出す。

**RactorEngine では強制しない**。listener ワーカーは同時に 1 接続しか保持せず (`live`)、保持中は accept に戻らないため、listener あたりの同時接続数は `workers_per_listener` (既定 `nprocessors * 4`) で構造的に頭打ちになる。512 という数字はそこでは到達し得ないので、Ractor 側にカウンタを持たせても意味がない。エンジン間の非対称だが、上限として機能しているという意味では等価。

**許容した制限**:
- ~~`dot_max_concurrent_handshakes` は依然として未強制。~~ **→ ADR-054 で実装。**
- ~~**平文 TCP リスナには同種の上限が無い**。ADR-049 で TCP 接続も持続するようになったので、53/TCP にも同じ形の枯渇余地が残っている。`tcp_max_connections` 相当が必要だが本タスクの範囲外。~~ **→ ADR-053 で解消。**
- 上限は listener 単位であってクライアント単位ではない。1 クライアントが全枠を占有し得る (per-client レートリミットはハンドシェイク後にしか効かない)。

**関連**: ADR-047 (limits の初出)、ADR-049 (前提を崩した変更・積み残しの記録元)、ADR-051 (`dot_listener_conn_refused` の追加先)、`engines/fiber/listener.rb`、`test/engines/fiber/test_dot_listener_e2e.rb`。

### ADR-055: DoH リスナ (RFC 8484) — HTTP/2 は外部に委譲する

**背景**: DoT (853) を喋れないクライアントがある。とくに **Windows 11 は DoH に対応するが DoT には対応しない**。ブラウザ (Firefox TRR / Chrome) も DoH のみ。§9.3.5 は「DoH/DoQ は HTTP/2/3 状態機械という CVE 履歴の長いコンポーネントを攻撃面に加える」として採用時の再評価を求めており、ADR-047 の攻撃面評価でも DoH は明示的に対象外としていた。

**決定**: 下り DoH リスナを FiberEngine に実装する。上り (DoH forwarder) は作らない — DoT forwarding が実装済みで未使用のため、同じ役割の経路を増やす価値がない。

- **HTTP/2 は自前で持たない**。`async-http ~> 0.99` に委譲し、carbuncle が書くのは「HTTP リクエスト ⇄ DNS wire メッセージ」の変換だけ。フレーミング・HPACK・フロー制御・ストリーム状態には触れない。gemspec の runtime 依存に置くが、`lib/carbuncle.rb` では require せず `DohListener` が自分で require する (DoH 未設定なら HTTP スタックをロードしない)。
- **プロトコル規則は純粋層に置く** (`Pure::Doh`)。`decode_dns_param` / `max_age` / `normalize_media_type` / `classify` はすべて素の Ruby 値に対する関数で、TLS サーバを立てずにテストできる。engine 側に残るのは配管だけ。
- **既存の transport と同じ扱い**。`Iterator#handle` に渡すので、ブロッキング・キャッシュ・coalescing・DNSSEC 検証・レートリミット・テレメトリはすべて現状のまま効く。
- **ALPN を引数化する** (§6.0)。`Shared::Tls.build_server_context(alpn_protocols:)` を追加し、DoT は `["dot"]` (既定)、DoH は `["h2", "http/1.1"]`。証明書ファイルは共有できるが SSLContext は transport ごとに分ける — 共有すると片方の ALPN が壊れる。
- **v1 は tailnet 限定 bind を運用前提**にする。Config は `0.0.0.0` を拒否しない (保守できない拒否リストを持たない判断) が、公開に必要なもの (オープンリゾルバ対策、アクセス制御、abuse 対策) は何も実装していない。公開する場合は別 spec を起こし §9.3.5 を再評価する。
- レートリミット超過は **DNS の REFUSED を HTTP 200 で**返す。HTTP 4xx はクライアントに「リゾルバが壊れている」と解釈されフォールバックされるため、DNS レベルの拒否として表現する。既存 transport とも揃う。
- `X-Forwarded-For` は読まない。信頼するとクライアントがレートリミットの識別子を詐称できる。前段プロキシは v1 のスコープ外。
- CORS ヘッダは出さない。`OPTIONS` は 405。Firefox TRR / Windows は JS ではないので不要。

**§9.3.5 の再評価結果**: 当初の懸念より状況は良い。`async-http` / `protocol-http2` / `protocol-hpack` は**すべて純 Ruby** で、memory-unsafe surface は増えない (design doc が想定していた `nghttp3` は C 拡張)。一方 **HTTP/2 固有の DoS は継承する** — Rapid Reset (CVE-2023-44487)、HPACK bomb、CONTINUATION flood 等は protocol-http2 の実装品質に依存し、carbuncle 側の緩和は接続数上限まで。`docs/security-tracking.md` に 3 gem を priority 高で追加した。露出範囲 (tailnet 限定) が主要な緩和策である点は変わらない。

**許容した制限**: `async-http` は pre-1.0 で API 変更のリスクがある (`~> 0.99` で固定、更新時は E2E で確認)。RFC 8467 padding、`application/dns-json` (RFC 8427)、per-client policy は v1 のスコープ外。

**関連**: ADR-047 (DoT リスナ)、ADR-050 (フルチェーン提示・同じ証明書ロードを使う)、ADR-056〜058、`dns-resolver-phase5-doh-spec.md`、`docs/doh.md`。

### ADR-056: DoH は FiberEngine 限定 — Engine 等価性の初の明示的な例外

**背景**: §5.1 は「Engine 等価性は conformance Pass/Fail 一致」と定めており、Phase 1〜5 のすべての機能は 3 エンジン (Ractor / Fiber / SyncDriver) で等価に動いてきた。ADR-052〜054 の Fiber 限定は「Ractor は構造的にその制限が不要」という理由であって機能差ではなかった。DoH は違う — `async-http` は fiber 前提で、RactorEngine には載らない。

**決定**: DoH を **FiberEngine 限定**とし、§5.1 への初の明示的な例外として記録する。

- **3-way conformance の対象に含めない**。`test/engines/conformance/` は DoH を扱わない。
- **`engine: ractor` (省略時の既定を含む) + `listen.doh` は起動時に `Config::ValidationError`** で落とす。メッセージは `listen.doh requires engine: fiber` を含む。黙ってリスナが立たないのが最悪の結果であり、engine を勝手に fiber に切り替えるのはもっと悪い。既定 engine (`"ractor"`) 自体は本 Phase では変えない (ADR-073 で `"fiber"` に変更した)。

**根拠**: HTTP/2 を自前実装しない (ADR-055) 以上、fiber 前提のライブラリに乗ることは avoidable ではない。等価性を守るために DoH を諦めるか、等価性に例外を作るかの二択で、後者を選んだ。例外を**設定エラーとして可視化する**ことで、「動くはずのものが動かない」形にはしない。

**関連**: §5.1、ADR-055、`Shared::Config.build_listen_specs`。

### ADR-057: DoH の接続上限と、観測できないもの

**背景**: ADR-052/053/054 の上限・スロットルは **accept を自分で持っていること**が前提だった。DoH では async-http が accept を握るため、そのままでは適用されない。上限なしで出せば、塞いだばかりの枯渇余地を DoH で開け直すことになる。spec §6.5 は実装時に (1) ライブラリの API → (2) accept の自前ラップ → (3) `Async::Semaphore` で同時リクエスト数に読み替え、の順で試し、最初にできたものを採る、と決めていた。

**決定**: **(2) が通った**。`Async::HTTP::Endpoint#accept { |peer, address| ... }` を自分で回し、`Async::HTTP::Server#accept(peer, address)` に渡す。これで per-connection のフックが持て、`doh_max_connections` (既定 256) を強制できる。

実装して初めて分かった 3 点を記録する。

- **数えている量が ADR-052 と違う**。TLS ハンドシェイクは io-endpoint の wrapper 内で accept ブロックに届く**前に**完了している。したがって数えているのは「ハンドシェイク成立後・未クローズ」の接続で、ADR-052 の「accept 済み (ハンドシェイク中を含む)」ではない。ハンドシェイク途中の接続は carbuncle からは見えない。`docs/doh.md` に明記した。
- **`doh_listener_handshake_fail` は観測できない**。平文で TLS ポートに繋いでも accept ブロックには届かず、例外は async 側で処理される。列は置くが**常に 0** になる (ADR-058)。
- **`dot_max_concurrent_handshakes` 相当は移植できない**。ハンドシェイクを async-http が持つため ADR-054 のスロットルを当てる場所がない。接続数上限で代替する。HTTP/2 は 1 接続で多数ストリームを張るので、**接続数上限は fd を守るが CPU は守らない**。公開時の別 spec で再評価する。
- `doh_idle_timeout_ms` は limits に置いたが async-http に渡せる口が見つからず、**既定に任せている**。SETTINGS / max header / max concurrent streams も同様に既定のまま (limits キーを足していない)。
- client_addr は `endpoint.accept` が渡す `Addrinfo#ip_address` を **fiber storage (`Fiber[]`)** でリクエストハンドラに渡す。HTTP/2 のストリームごとの fiber にも継承されることを実測で確認した。

**関連**: ADR-052/053/054 (accept を持つ側の上限)、ADR-055、`engines/fiber/doh_listener.rb`。

### ADR-058: DoH 観測性 — `doh_*` 4 列

**背景**: DoT の層 2 (ADR-051) と同じ問題。`queries_*` に transport 列は無く、`stats_hourly.total` は全 transport の合計なので、DoH 分を既存列から切り出せない。

**決定**: `DOH_EVENTS` 4 キー (`listener_handshake_ok` / `listener_handshake_fail` / `listener_queries` / `listener_conn_refused`) を `stats_hourly` / `stats_hourly_by_engine` に `doh_<key>` 列として additive 追加する (`migrate_doh_columns!`、contract v1 のまま)。上り DoH が無いので `iterator_*` は置かない。

- **`queries_*` に `transport` 列は足さない** — ADR-051 と同じ判断。
- **`reason` では分割しない** — ADR-051 と同じ (2026-08-15 に DoT 側で実測のうえ見送り済み)。
- `queries_per_doh_conn` は列にせず reader で導出 (`doh_listener_queries / doh_listener_handshake_ok`)。**分子に `total` を使ってはいけない**理由は ADR-051 の訂正と同じ。
- `doh_listener_queries` は rate_limited の REFUSED を**含まない** (DoT と同じ)。
- HTTP の path / query string / `dns` パラメータ / ボディは**どのイベントにも出さない**。GET の `?dns=` は base64 を戻せば qname が復元できるため。access log は書かない。

**許容した制限**: `doh_listener_handshake_fail` は常に 0 (ADR-057)。列を残したのは、将来 async-http が失敗を公開したときに additive な変更なしで埋められるようにするため。

**関連**: ADR-051 (先行事例と訂正)、ADR-057、`Shared::TelemetryDB::DOH_EVENTS`、`docs/telemetry-schema.md` §4。

### ADR-059: 上流 UDP socket は NS に `connect()` する / source port はカーネルに任せる

**背景**: §9.3.3 は「source port randomization」を対策として挙げ、`[:random_bytes, 18]` の内訳にも source port 用の 2 byte が入っていた。実装を確認すると、3 driver (Fiber / Ractor / SyncDriver) はいずれもクエリごとに未 bind の `UDPSocket` を作って `send(packet, 0, ip, port)` → `recvfrom` しているだけで、2 byte は `apply_random_bytes` で読み飛ばされていた。ポートは結果としてカーネルがクエリごとにランダムに選んでいた (Linux `udp_lib_get_port` は乱数起点で ephemeral range を走査する) ので randomization 自体は成立していたが、その隣に穴があった: socket が **unconnected** なので `recvfrom` は**任意の送信元**のデータグラムを受け取り、`apply_response(state, bytes, source)` の `source` も未使用 (しかも driver が渡すのは送信先アドレスで実際の送信元ではない)。つまり応答の送信元 (address, port) を誰も照合していなかった。RFC 5452 §9.1 が前提にしている「送信元アドレス一致」が無いため、off-path 攻撃者は NS の IP を詐称する必要すらなく、BCP38 の ingress filtering が効く網内からでも自分の IP のまま ephemeral port に投げ込めば、残る防壁は TxID 16 bit + 0x20 + bailiwick だけだった。

**決定**:
- 3 driver の `udp_send_recv` (と `test/support/smart_driver.rb` の同等箇所) は `send` の前に `sock.connect(ip, port)` する。宛先以外の (address, port) からのデータグラムはカーネルが捨て、`apply_response` には届かない。検証を pure 層でなくカーネルに置くのは、pure 層が見るのは 1 データグラムだけで「先に届いた偽物を捨てて本物を待つ」ことができないため (pure 層で弾くと `retry_or_fallback` で本物ごと失う)。
- source port は引き続き**カーネルに任せる** (クエリごとに新しい未 bind socket、往復後に close)。ユーザランドで乱数ポートに `bind` し直す実装はしない — 衝突時の再試行が要り、カーネルの選択より良くなる根拠がない。
- `[:random_bytes, 18]` の 2..3 byte 目は**予約 (未使用)** として残す。n を 16 に詰めると 0x20 エントロピーのオフセットがずれ、固定バイト列を与えるテストの期待ケースが変わるため。

**副次効果**: connected UDP では ICMP port unreachable が `ECONNREFUSED` として見えるので、死んだ NS に対して `upstream_timeout_ms` を待ち切らず即 `nil` (→ `retry_or_fallback`) になる。

**訂正**: §9.3.3 の「Iterator ごとに ephemeral port を都度 randomize」、§4 Effect descriptor 表の「TxID / source port / 0x20 / DNS Cookie」、phase0 spec §6.2 の「source port 2 byte」は実態と異なっていた (ポートは Iterator ごとではなくクエリごとで、決めているのはカーネル。DNS Cookie は未実装で effect も使っていない)。いずれも本 ADR に合わせて書き換えた。

**関連**: RFC 5452 §9.1 / §10、RFC 6056、§9.3.3、`Pure::Iterative.apply_random_bytes`、`test/reference/test_upstream_udp_send_recv.rb`。

### ADR-060: RFC 6303 のローカル応答ゾーン (locally served zones) を既定で有効にする

**背景**: `1.0.168.192.in-addr.arpa PTR` のようなプライベート / loopback / link-local / 文書用アドレスの逆引きは、ほかの名前と同じく root から iterative に解決され、最終的に AS112 のサーバーへ届いていた。これらの名前はグローバルな意味を持たないので、外に出すこと自体が無駄な往復であり、LAN の構成を公開網へ漏らすことでもある。RFC 6303 §3 は iterative resolver に対し、§4 のゾーンを空ゾーンとしてローカルに応答することを求めている。

**決定**:
- `Pure::LocalZones` に RFC 6303 §4.1〜§4.6 の 33 ゾーンを固定リストとして持つ (RFC 1918 の 18 ゾーン、RFC 5735/5737 の 7 ゾーン、`::` / `::1`、`d.f.ip6.arpa`、link-local 4 ゾーン、`8.b.d.0.1.0.0.2.ip6.arpa`)。応答は §3 の空ゾーンそのもの: apex より下は AA=1 の NXDOMAIN、apex では SOA / NS / ANY に答え、それ以外は NODATA。負応答の authority には必ず SOA を入れる (RFC 2308 の negative cache 用)。SOA / NS は §3 の推奨値どおり (NS = ゾーン名、MNAME = NS の target、RNAME = `nobody.invalid.`、TTL と negTTL はどちらも 10800)。class IN のみを対象にする。
- 判定位置は 3 driver (SyncDriver / Fiber / Ractor) とも **policy 判定の直後、aggressive NSEC・cache・upstream・DNSSEC 2nd pass より前**。blocklist が同じ名前を載せていれば policy が先に勝つ。DNSSEC 検証は通さず、AD は立てない。外で解決した場合、AS112 へ委任されているゾーン (例: `10.in-addr.arpa`) は DS が無いので insecure になり、委任されていないゾーンは親の署名付き NXDOMAIN (secure) になる。後者の AD は失うことになるが、RFC 6303 がローカル応答を求めているのはまさにこの問い合わせを外へ出さないためなので、それを受け入れる。
- **forwarding モードでも適用する** (Unbound の既定と同じ)。上流が公開 DoT resolver である場合に、プライベートな逆引きを渡さないため。LAN の PTR を知っている家庭用ルーターなどへ forward している場合は、該当ゾーンを `disable` する。
- 設定は `local_zones.rfc6303` (bool、既定 true) で全体を切り、`local_zones.disable` (ゾーン名の配列) でゾーン単位に外す。RFC 6303 §3 の「無効化の手段を MUST、ゾーン単位を SHOULD」に対応する。`disable` に §4 に無いゾーンを書くと起動エラーにする。typo をしたまま黙ってそのゾーンが応答され続けるのを防ぐため。restart-only (`set_config` の `HOT_RELOADABLE` には入れない)。
- telemetry は `decision = allow`、`cache = local` (control/schema/README.md §4.2 に追記。列挙値の追加なので contract_version は据え置き)。ブロックではないので `queries_blocked` も `stats_hourly.blocked` も数えず、`blocked_only` ログにも載らない。LAN 機器の PTR 引きは頻繁なので、ログに載せると埋もれるだけになる。

**スコープ外**:
- SOA / NS の値を設定で変える手段 (§3 は SHOULD)。既定値で困る事例がないため入れていない。
- IANA "Locally-Served DNS Zones" registry に RFC 6303 以後に追加されたゾーン (`64.100.in-addr.arpa`〜`127.100.in-addr.arpa` (RFC 6598)、`home.arpa` (RFC 8375) など)。RFC 6303 §4 の初期リストだけを実装した。
- `carbuncle-resolve` (一回きりのデバッグ用 CLI) は `SyncDriver#resolve` を直接呼ぶので、この判定を通らない。実際に AS112 から何が返るかを見る用途にはこのほうが都合がよい。

**関連**: RFC 6303 §3 / §4、RFC 2308、RFC 7534 (AS112)、`Pure::LocalZones`、`test/pure/local_zones/test_local_zones.rb`、`test/engines/conformance/test_differential.rb`。

### ADR-061: 権威サーバへの opportunistic DoT (RFC 9539)

**背景**: iterative 解決の carbuncle → 権威の区間は平文で、経路上の受動的な盗聴者にクエリが見える。RFC 9539 は、事前の合意も認証も無しに、NS の IP の 853 へ DoT (か DoQ) を試して使えれば使う方式を定めている。Google Public DNS などが運用しており、権威側も一部 (root の b / h、Knot / NSD / BIND の DoT) が対応している。

**決定**:
- **DoT のみ**。ADoQ は Ruby に実用的な QUIC スタックが無い (RFC 9539 §4.4 はどちらか一方で要件を満たす)。
- **engine 側の bolt-on**。`Pure::Iterative` の `[:query_ns, addr, packet, transport]` は変えず、Fiber の `:query_ns` 処理の中で `Engines::Fiber::Adot` が送り方を決める。判定は純粋層の `Pure::Adot.decide` (DoT のみ / Do53 + probe / Do53 のみ)。DoT の失敗は同じ呼び出しの中で Do53 に送り直すので、state machine が `nil` を受け取るのは Do53 も失敗したときだけで、`retry_or_fallback` の意味が変わらない。RFC 自身が「既存の Do53 処理へのフック」として書いている。
- **probe は応答まで確認する**。状態の無いサーバには Do53 ですぐ送り、並行して同じクエリを DoT でも送る。ハンドシェイクだけでなく、TxID と question が一致する応答が返って初めて success にする (853 で TLS は話すが DNS を返さないサーバを除くため)。rcode は見ない。解決は probe を待たない。
- **success のサーバには DoT のみ** (persistence 3 日)。不正な応答 (照合失敗) も含め、失敗したら fail にして同じサーバへ Do53 で送り直す。相手がアイドル接続を閉じたのは失敗にしない (`DotPool` が 1 回だけ張り直す)。fail / timeout のサーバは damping (1 日) の間 probe しない。
- **timeout を 2 つに分ける**。probe の connect + ハンドシェイクは RFC の 4 秒。success のサーバへ前景で張る接続は解決を直接待たせるので `upstream_timeout_ms` と同じ 1.5 秒。
- **混雑時も平文に落とさない**。サーバあたりの接続 (2 本) が使用中なら空くまで待つ (RFC §4.6.1 は success のサーバに Do53 を送らないよう求めている)。総接続数 (256) が上限ならアイドルの最古を閉じ、閉じられるものが無いときだけそのクエリを Do53 で送る (§4.6.10)。probe は同時 16、待ち行列 256 で、溢れたら捨てる。
- **SNI を送らず、どんな証明書も受け入れる** (§4.6.3.3 / §4.6.3.4)。`Shared::Tls` の opportunistic プロファイルに `auth_name: nil` を渡すだけで済む。ALPN は `dot`。
- 状態は **IP 単位** (§4.2)、上限付きの LRU。宛先アドレスの種別 (RFC 1918 など) では区別しない。

**スコープ外**: ADoQ、EDNS padding (RFC 7830 / 8467、§4.6.8.1 の SHOULD。`Pure::Wire` に EDNS option の書き込みが無い)、TLS 1.3 early data、セッション再開チケット、pipelining、送信元 IP ごとの状態表、keepalive 用の合成クエリ。

**受容したリスク**: 能動的攻撃者 (853 を落とせば Do53 に戻る、証明書を検証しないので MITM できる)。初回・damping 中・枯渇時の平文。glue で任意の IP:853 へ接続させられること (§9.3.9)。

**関連**: RFC 9539、`dns-resolver-phase5-adot-spec.md`、`Pure::Adot`、`Engines::Fiber::Adot`、`Engines::Fiber::DotPool`、ADR-045 (訂正ノート)、ADR-062〜064。

### ADR-062: ADoT は FiberEngine 限定

**背景**: ADR-056 (DoH) に続き、エンジン等価性 (§5.1) の例外になるかどうか。

**決定**: FiberEngine だけに入れる。Ractor に入れるには、状態表を共有する専用 Ractor (FetchLimiter 型) と上流 DoT の接続プール (ADR-045 で fast-follow のまま) の両方が要り、本番が Fiber である現状では見合わない。SyncDriver にも入れない — conformance の oracle で、ADoT は応答内容を変えないので oracle 側に持つ意味がない。`engine` が fiber 以外 (省略時の ractor を含む) か `mode: forwarding` で `upstream.adot.enabled: true` なら起動時の設定エラーにする。黙って Do53 で動かすと「有効にしたつもりで平文」になるため。conformance は「ADoT 有効の Fiber」と SyncDriver の Pass/Fail 一致を、probe 中と DoT のみの両方で見る。

**関連**: ADR-056、`Shared::Config.build_adot`、`test/engines/conformance/test_upstream_differential.rb`。

### ADR-063: ADoT 観測性 — `adot_*` 6 列 + control plane

**背景**: ADoT の効果は「上流クエリのうち何 % を暗号化できたか」で測る (RFC 9539 §6.2 が実装者に報告を求めている値)。本番の `query_log: blocked_only` では allow 行が残らないので、`queries_*` からは出せない。

**決定**:
- ADR-051 / ADR-058 と同じ配線で `stats_hourly` / `stats_hourly_by_engine` に 6 列を足す: `adot_sent_encrypted` / `adot_sent_cleartext` / `adot_handshake_ok` / `adot_handshake_fail` / `adot_probe_ok` / `adot_fallback`。`migrate_adot_columns!` で additive に追加するので contract v1 のまま。
- **数えるのは「ワイヤに書いた回数」**。平文で送った時点で漏れているので、応答が返ったかどうかは関係ない。EOF で張り直して 2 回書けば 2、probe で両方に送れば両方に 1。暗号化率 `sent_encrypted / (sent_encrypted + sent_cleartext)` と `queries_per_adot_conn` は reader が導出する。**`total` を混ぜない** (ADR-051 の訂正と同じ理由)。
- **`dot_iterator_*` は流用しない**。forwarding の意味で定義されている。
- **無効時は数えない**。列名の `adot_` と意味を一致させるため。有効化前の比較値は取れないが、有効化直後はほぼ 0% から始まるので推移で読める。
- `reason` で分割しない (ADR-051 と同じ)。理由は JSON イベント `iterator.adot_*` で見る。probe の成功 (`adot_probe_ok`) は info、失敗は debug (大多数の権威は 853 を開けていないので失敗が正常系)。qname はどのイベントにも入れない。
- 状態表の今の姿は時間別カウンタで表せないので、control plane の `stats` に 7 項目を足す: サーバ数 (success / fail / timeout)、開いている接続数、待ち行列の probe 数、捨てた probe の累計、総接続数の枯渇で Do53 に回した累計。

**関連**: ADR-041 / ADR-051 / ADR-058、`Shared::TelemetryDB::ADOT_EVENTS`、`docs/telemetry-schema.md`、`docs/adot.md`。

### ADR-064: ADoT の状態ファイル

**背景**: RFC 9539 §4.5 は status / initiated / completed / last-response を再起動越しに保持するよう求める。保持しないと再起動のたびに全サーバを probe し直し、damping 中だった非対応サーバにも接続する。

**決定**:
- JSON ファイル (`upstream.adot.state_path`、省略時は telemetry DB と同じディレクトリの `adot-state.json`、どちらも無ければ in-memory のみ)。形式は `{"version": 1, "servers": {"<ip>": {"dot": {...}}}}` で、トランスポートでネストして将来の ADoQ に備える。status が null のエントリは書かない。LRU 順に書き、読み込みで順序を復元する。
- **時刻は wall-clock の epoch ms**。monotonic は再起動で起点が変わる。時計が巻き戻ると経過時間が負になるが「まだ期限内」と読まれるだけで安全側に倒れる。接続の打ち切りは engine が monotonic の deadline で行い、RFC の pending timeout を wall-clock で測ることはしない。
- 5 分ごと (変更があったときだけ) と停止時に書く。`<path>.tmp` に書いて rename する (RFC 5011 の管理状態は直接上書きしていて、途中のクラッシュで壊れうる)。停止時に進行中だった probe の結果は記録しない (打ち切りを失敗と記録すると damping の 1 日そのサーバを試さなくなる)。
- 読めない・壊れている・version が違う → warn (`iterator.adot_state_load_failed`) を出して空から始める。状態はキャッシュなので起動は止めない。個々の不正なエントリはそれだけ捨てる。書き込み失敗も warn で続行し、起動時にパスの検査はしない。全サーバをリセットしたければファイルを消して再起動する。

**関連**: RFC 9539 §4.5、`Engines::Fiber::AdotStateStore`、ADR-036。

### ADR-065: 空の C 拡張を削除する

**背景**: gem の雛形が作った `ext/carbuncle/` は `Init_carbuncle` で `Carbuncle` モジュールを定義するだけで、中身のある C コードは一度も入らなかった (0 章の「当面は空のまま保持」)。それでも `lib/carbuncle.rb` が `require` するので、テストもデプロイも `rake compile` を先に走らせる必要があった。コンパイルした `.so` はビルドした Ruby の `libruby` に結び付くため、別の Ruby で動かすには毎回ビルドし直す必要があった。Ruby を 4.0.9 に上げた後、手元で 4.0.5 を使って起動しようとしたところ、4.0.9 向けにビルドした `.so` を読めずに落ちた。

**決定**: `ext/` を削除し、gemspec の `extensions`、Rakefile の `Rake::ExtensionTask` と `compile` タスク、Gemfile の `rake-compiler` を外す。`rake` の既定タスクは `test standard steep` になる。`Carbuncle` モジュールは Ruby 側 (`lib/carbuncle.rb`) ですでに定義している。依存 gem には `io-event` などビルド時にコンパイルする C 拡張があるので、ビルド環境の `build-essential` は残す。

**移行**: push deploy の post-receive hook にある `bundle exec rake compile` を消す (`docs/operations.md` §9.8)。残っていると hook はそこで止まり、restart まで進まない。

**関連**: 0 章「実装スタックの確定事項」、`docs/operations.md` §9。

### ADR-054: `dot_max_concurrent_handshakes` は上限ではなくスロットル

**背景**: ADR-047 で置かれた 3 つ目の未使用 limits。ADR-052 で `dot_max_connections` がハンドシェイク中の接続も数えるようになり部分的に代替されていたが、**守っている資源が違う**。`dot_max_connections` は fd とメモリを抑える。ハンドシェイクが抑えるべきなのは **CPU とリアクタの応答性**で、TLS ハンドシェイクはこの listener がやる唯一の高コスト処理 (単一リアクタスレッド上の非対称暗号) である。512 本が一斉にハンドシェイクを始めれば、接続数の上限には引っかからないまま、確立済み接続のクエリが待たされる。

**決定**: `Async::Semaphore` で**スロットル**する — 超過分は拒否せず順番待ちさせる。名前どおり「同時実行数」の制御であり、容量の上限ではない。セマフォはハンドシェイクの間だけ保持し、接続の生存期間中は持たない (持てば `dot_max_connections` と二重になる)。listener インスタンスごとに 1 つ、リアクタ内で遅延生成する (iterator の上流プールと同じ形)。

待ち行列の長さは `dot_max_connections` が抑えるので、最悪の待ち時間は `dot_max_connections / dot_max_concurrent_handshakes × dot_listener_handshake_timeout_ms` = 既定値で 512 / 64 × 3 秒 = **24 秒**に収まる。攻撃下でしか起きず、かつ有界なのでこれを許容する。速い失敗を選ぶなら acquire にデッドラインを付けて拒否に倒す設計もあり得るが、正当なクライアントを落とすのと引き換えなので採らなかった。

拒否ではないためログイベントは出さない (毎回の待ちを warn で出せばノイズにしかならない)。代わりに control plane の `stats` に `dot_handshakes_throttled` を出す。競合したときだけ増えるので、正常時は 0 のまま。

**許容した制限**:
- 上の 24 秒。デッドライン付き acquire は将来の選択肢として残す。
- RactorEngine は対象外。ADR-052 / ADR-053 と同じく、ワーカーが同時に 1 接続しか扱わない構造上、同時ハンドシェイク数は `workers_per_listener` で頭打ちになる。
- スロットルは listener 単位でクライアント単位ではない。

**関連**: ADR-047 (limits の初出)、ADR-052 / ADR-053 (同時期の接続上限・こちらは拒否)、ADR-045 (`Async::Semaphore` の先行事例)、`engines/fiber/listener.rb`。

### ADR-053: `tcp_max_connections` — 平文 TCP リスナにも同じ上限を

**背景**: ADR-052 が DoT に上限を入れた時点で、平文 TCP は同型の穴を抱えたまま残っていた。ADR-049 は DoT と平文 TCP の**両方**を持続接続に変えているので、枯渇余地も両方に生じている。しかも 53/TCP は UDP の truncation フォールバックでネットワーク上の全クライアントが通る経路で、DoT より露出が広い。DoT だけ塞いで TCP を放置するのは順序として逆だった。

**決定**: `tcp_max_connections` (既定 **256**) を limits に追加し、FiberEngine の `accept_tcp` で ADR-052 と同じ形で強制する (上限到達中は accept 直後に close、カウンタは listener ごとの Integer、解放は `respond_tcp` の `ensure`)。既定を DoT の 512 より低くしたのは、53/TCP の接続が truncation フォールバック主体で短命かつ本数が少ないため、および両者の合計がプロセスの fd 上限に収まる必要があるため。

断ったときは `listener.tcp_conn_refused` (`warn`) を出す。**時間別カウンタは付けない** — `stats_hourly` の `dot_*` 列族は DoT スコープの設計なので、平文 TCP のためだけに `tcp_*` 列族を起こすのは重い。代わりに control plane の `stats` に出る `tcp_conns_refused` カウンタで見る (openapi の stats は `additionalProperties: true` 相当で追加カウンタを許容済み)。対称性のため DoT 側にも `dot_conns_refused` を追加した。

**許容した制限**:
- ~~**fd の総量は誰も見ていない**~~ **→ 対処済み**: unit に `LimitNOFILE=8192` を明示した (`deploy/systemd/carbuncle-resolver.service`、`docs/operations.md` §3.3.1)。上限は listener 単位なので DoT 512 + TCP 256 + 上流ソケット + SQLite が systemd 既定の soft 1024 を超え得て、超えると上限到達前に accept が `EMFILE` で失敗し上限が上限として機能しなくなる。**既存デプロイでは unit の再配置 + `daemon-reload` が必要** (`restart` だけでは反映されない)。`limits` で接続上限を引き上げるときは `LimitNOFILE` も併せて見直すこと。
- RactorEngine は ADR-052 と同じ理由で対象外 (ワーカーあたり 1 接続、`workers_per_listener` で構造的に頭打ち)。
- 上限は listener 単位でクライアント単位ではない。

**2026-11-02 訂正**: 接続数の上限は入ったが、平文 TCP にはフレームの読み取りの期限が無かった。`respond_tcp` は最初の 1 バイトで無通信の待ちを抜けると、その後の `conn.read(2)` / `conn.read(plen)` を期限なしで待っていたので、1 バイトだけ送って止まる接続が 256 本あれば上限が埋まり、その fiber は `stopped?` も見ないので停止も止めていた (Phase 6 spec R-26)。DoT は ADR-049 のときから `dot_listener_handshake_timeout_ms` でフレームを縛っている。新しい limits `tcp_listener_read_timeout_ms` (既定 3000) で、フレームの残りと応答の書き込みを縛るようにした。待ちはすべて `POLL_INTERVAL` ごとに `stopped?` を見る。

**関連**: ADR-049 (持続接続にした変更)、ADR-052 (DoT 側・同じ形)、`engines/fiber/listener.rb`、`test/engines/fiber/test_tcp_listener_e2e.rb`。

### ADR-051: DoT 観測性 層 2 — `dot_*` 時間別カウンタ

**背景**: 層 1 (JSON 構造化イベント) は障害時の切り分けには効いたが、トレンドが見えない。加えて `listener.dot_handshake_ok` は `debug` イベントなので、本番の `logging.level: info` では**ハンドシェイク数を知る手段が無い**。ADR-049 の接続再利用が実際に効いているかを継続的に確認する術も無かった。

**決定**: ADR-041 (DNSSEC タリー) と同一の配線で 6 列を追加する。engine の in-memory per-hour タリー `{hour_ms => {key => count}}` → `rollup_hour(extra_dot:)` → `stats_hourly` / `stats_hourly_by_engine` の `dot_<key>` 列。列は層 1 のイベントと 1 対 1 (`dot_iterator_handshake_ok` / `_handshake_fail` / `_query_fail` / `_all_failed`、`dot_listener_handshake_ok` / `_handshake_fail`)。`migrate_dot_columns!` が `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT 0` で additive に足すので **contract v1 のまま**、既存行は 0 backfill。

- **`reason` で分割しない**。カウンタは「いつから起きたか」、JSON ログは「なぜ」と役割を分ける。`reason` の列挙値をスキーマに固定しないので、新しい `reason` が増えても列追加が要らない。分割が必要になれば additive に後付けできる。
- **タリーは logger を通さない**。`@engine.observe_dot(key)` / `tel << [:dot_observe, ts, key]` を各発火点に置き、`logging.level` に関係なく数える。これが本番で `handshake_ok` を見る唯一の経路になる。
- **`queries_per_conn` は列にせず reader で導出**する (`dot_listener_queries / dot_listener_handshake_ok`)。ADR-049 の直接の readout で、1 接続 1 クエリなら ~1.0。当初は分子に `total` を使ったが、`total` は全トランスポート・全クライアントのクエリ数なので DoT 限定のハンドシェイク数と割ると比にならない (本番の最初の読み出しで 3 ハンドシェイクに対し 32259 queries/conn という値が出て発覚)。`queries_*` に transport 列が無く既存列からは導出できないため、7 本目のカウンタ `dot_listener_queries` (DoT 接続上で返した応答数) を追加して分子にした。
- 読み取り側 (`TelemetrySummary`) は read-only で開くため migrate できない。`dot_columns?` で列の有無を見て、無ければ 0 として扱う (`table_exists?` と同じ寛容さ)。

**許容した制限**: DNSSEC タリーと同じく in-memory なので、進行中 (`provisional = 1`) の時間のカウントは再起動で部分的に失われる。上り 4 列は forwarding モードでしか動かず、現行の本番構成では常に 0。

**成果**: 投入直後に `queries_per_conn` が ADR-049 の idle timeout の妥当性を実測で決着させた (ADR-049 の「実測」節)。カウンタが無ければ「延ばせば改善するはず」という推測のまま既定値を触っていた。

**`reason` 分割の再検討 — 2026-08-15 に見送り確定**: 導入時は「本番のデータを見てから `reason` 別の列が要るか判断する」としていた。7 日分で `dot_listener_handshake_fail` / `dot_iterator_handshake_fail` はいずれも **0**。分割の動機だった 2026-08-11 の `ECONNRESET` 連打は証明書不備 (ADR-050) が原因で既に解消しており、かつ**このリスナは tailnet 内にしか露出していない** — インターネットに開いた 853 なら scanner が `tls_error` を常時積むが、ここでは正当なクライアントしか来ない。よって待っても材料は増えないと判断し、「数日待つ」ではなく**トリガー条件**に変換して本項を閉じる。

再検討の条件と手順:

```sh
# 1. カウンタが動いているか (7 日分)
sudo sqlite3 -readonly /var/lib/carbuncle/stats.db \
  "SELECT SUM(dot_listener_handshake_fail), SUM(dot_iterator_handshake_fail)
   FROM stats_hourly WHERE hour >= (strftime('%s','now','-7 days') * 1000);"

# 2. 動いていたら reason の分布を見る
sudo journalctl -u carbuncle-resolver --since "-7d" -o cat \
  | jq -r -R 'fromjson? | select((.event? // "") | endswith("dot_handshake_fail")) | "\(.event)\t\(.payload.reason)"' \
  | sort | uniq -c | sort -rn
```

- 合計がほぼ 0 → 現状維持 (今回はこれ)。
- 0 でないが単一の `reason` が支配的 → 現状維持。カウンタが動いた時点でログを見れば分かる。
- 0 でなく `reason` が混在 → そこで初めて列を足す。additive なので contract v1 のまま追加できる。

853 を tailnet の外に開くなら前提が変わるので、そのタイミングで再評価すること。

**関連**: ADR-041 (先行事例)、ADR-047 / ADR-049 (層 1 のイベントと接続再利用)、`Shared::TelemetryDB::DOT_EVENTS`、各エンジンの telemetry、`docs/telemetry-schema.md` §4。

### ADR-066: trust anchor の健全性チェックと SIGHUP 再読込 (RFC 5011 は接続しない)

**背景**: RFC 5011 の状態機械 (`Pure::DNSSEC::ManagedKeys`) はエンジンに接続されておらず (ADR-036 の 2026-11-02 訂正)、trust anchor は起動時に 1 度読むだけだった。2026-10-11 の root KSK ロールオーバー以降、KSK-2017 だけの anchor では署名付きゾーンがすべて SERVFAIL になる。本番は Debian `dns-root-data` の `/usr/share/dns/root.key` を使っていて、apt の更新で KSK-2024 を得ていたため無事だった。加えて、RRSIG の無い応答を DS をたどって未署名と証明するように直すと (ADR-067)、anchor が古いときの被害は「署名付きゾーンだけ」から「全ドメイン」に広がる。厳格化の前に、anchor の異常が見え、再起動なしに直せる状態にする必要がある。

**決定**:
- **RFC 5011 は当面接続しない。** 本番は `dns-root-data` のパッケージ更新で鍵が入れ替わる。接続するには ADR-036 の訂正にある 3 つの落とし穴 (書き込み先がパッケージ管理ディレクトリになる、DS 形式の anchor が 30 日検証できない、保存が原子的でない) を先に解く必要がある。
- **健全性チェック (FiberEngine)**: `. DNSKEY` を DO=1 で解決し、既存の検証パス (`DnssecValidation.check_anchor` → `build_chain` / `drive`) にかける。結果は `ok` (secure)、`unhealthy` (RRset は取れたが secure にならない)、`unknown` (RRset が取れない) の 3 値。リスナ起動後に 1 回、以後 1 時間ごと (定数 `Engine::ANCHOR_CHECK_INTERVAL_SEC`、設定項目にしない)、SIGHUP の再読込の直後に走らせる。起動は止めない。
- **ログ**: `dnssec.anchor_unhealthy` (error、`reason` / `signing_key_tags` / `anchor_key_tags`) は不健全な間ずっと毎回、`dnssec.anchor_check_failed` (warn) は `unknown` のたびに、`dnssec.anchor_ok` (info) は起動後最初と回復したときだけ出す。毎時の成功は出さない。
- **stats**: `dnssec_anchor_status` と `dnssec_anchor_checked_at` (epoch ms) を足す。additive なので `contract_version` は 1 のまま。DNSSEC 無効時はキーを出さない。
- **SIGHUP**: FiberEngine は trust anchor だけを読み直す (ポリシーは既存の `reload_policy` RPC のまま)。trap ではフラグを立てるだけで、リアクタ側の定期タスクが読む。パース失敗は古い anchor のまま `dnssec.anchor_reload_failed` (error)、成功は `dnssec.anchor_reloaded` (info) を出して即チェック。DNSSEC 無効時は何もしない。RactorEngine は SIGHUP を trap して `driver.reload_unsupported` (warn) を出すだけ (trap しないと既定動作でプロセスが終わる)。unit に `ExecReload=/bin/kill -HUP $MAINPID` を足し、`dns-root-data` の更新後は `systemctl reload` で済むようにする。

**許容した制限**: RactorEngine には健全性チェックも再読込も無い。Ractor は本番で使っておらず、既定エンジンでもない (ADR-073)。

**関連**: ADR-036 (訂正)、ADR-067、ADR-073、Phase 6 spec A-1 / A-2、`shared/dnssec_validation.rb`、`engines/fiber/engine.rb`、`docs/dnssec.md`。

### ADR-067: insecure は DS の認証付き不在に限る (ゾーンカットの判定)

**背景**: Chain は RRSIG の signer からゾーン境界を作り (signer の全サフィックス)、境界ごとに DS を取る。DS が無いと認証されたら、その名前が本当にゾーンカットかを見ずに「以下は未署名」(insecure) と決めていた (`Denial.verify_nsec_denial` の `_zone` 引数は未使用で、型ビットマップの NS / SOA も見ない)。偽の RRSIG の signer を署名付きゾーン内のホスト名にすれば、そのホストの DS NODATA (NS 無し) だけで答えが insecure になる。逆に、空の非終端 (ENT) を挟む委任では、ENT の NODATA 証明 (覆う NSEC の next が子孫、ワイルドカードの証明は無い。RFC 4035 §3.1.3.2) を認識できずに bogus になっていた。Phase 4 spec の「cut 間 ENT は NODATA-DS で continue 扱い」は実装されていなかった。設計レビュー (Phase 6 spec R-03) で判明した。

**決定**: DS の不在の証明を `Denial.ds_absence` で 3 通りに読み分ける。
- **NS あり・SOA なし・DS なし** (`:unsigned_delegation`) と **NSEC3 Opt-Out の被覆** (`:insecure_delegation`): 未署名の委任。以下は insecure。
- **NS なし** (ENT やホスト)、または**名前が存在しない** (署名付き NXDOMAIN): `:not_a_cut`。そこに委任は無いので、鍵を変えずに次のラベルへ進む (`Chain.step_over`)。答えがある以上その名前は存在するはずだが、ENT に NXDOMAIN を返す権威 (Route53 など) が実際にあり、bogus にするとその配下が引けなくなる。進んだ先が signer 自身なら、signer はゾーンではないので bogus (`:signer_not_a_zone`)。
- それ以外 (ビットマップに DS や SOA がある、証明が成り立たない): bogus。
- `verify_nsec_denial` は、覆う NSEC の next が qname の子孫なら ENT の NODATA (`:nodata`) と判定する。

**RRSIG の無い応答 (B-4、R-01)**: `build_chain` は、正答に RRSIG が無い、または否定応答に署名付きの NSEC/NSEC3 が無いと、DS を見ずに insecure を返していた。経路上の攻撃者は RRSIG を剥がすだけで改竄した答えを通せた (RFC 4035 §5 は、署名されるべきゾーンの RRSIG の欠落を bogus とする)。そこで、使える RRSIG (signer がオーナーの祖先のもの、Phase 6 spec B-1) が無い RRset と否定応答は、`Chain.start_unsigned` で root からオーナー名まで 1 ラベルずつ DS をたどる。上の読み分けで未署名の委任に当たれば insecure、署名付きの鍵がオーナー名まで続けば bogus (`:rrsigs_missing`、EDE 10)。insecure は「親が DS の不在を認証した」場合だけになる。DS / DNSKEY の取得は回答キャッシュに入るので、ウォームキャッシュでは追加の問い合わせが無い (テストで固定)。

**時間予算 (R-44)**: DNSSEC の副解決は取得のたびに新しい `total_resolve_timeout_ms` を持っていたので、1 クエリの解決全体が 15 秒を大きく超えうり、DS の降下でさらに増える。3 エンジンとも、クライアントのクエリを受けた時点から 1 つの期限で本解決・CNAME の各ホップ・副解決をすべて打ち切る。期限を過ぎた取得は `:timeout` を返し、`drive` は `indeterminate` (`:timeout`) で終える。検証できなかっただけで bogus とは言えないので、応答は SERVFAIL・EDE なし・bad cache にも入れない。

**関連**: ADR-033 / ADR-034、ADR-068 (CNAME のホップごとの検証)、Phase 4 spec (訂正)、Phase 6 spec B-2 / B-4、`pure/dnssec/chain.rb`、`pure/dnssec/denial.rb`、`shared/dnssec_validation.rb`。

### ADR-068: CNAME 鎖のホップごとの検証

**背景**: ADR-043 は「CNAME 複数ホップの per-hop RRSIG 保持なし。Chain は最終回答を検証する設計のため実害は限定的」として制限を受け入れた。実際には、検証側の `answer_rrset` は元の qname に qtype の RRset が無いと CNAME を選び、状態機械はその CNAME の RRSIG を捨てていた (`finalize_answer` が残すのは最終ホップの owner の RRSIG だけ) ので、CNAME を経由した応答は常に RRSIG 無しの insecure になっていた。最終の RRset はどの経路でも検証されておらず、CNAME の向き先も最終のアドレスも書き換えられた。CNAME の後の NXDOMAIN は元の qname について否認を確かめるので、正しい証明でも bogus になった。設計レビュー (Phase 6 spec R-04) で判明した。

**決定**:
- 状態機械の `follow_cname` は、DNSSEC 有効時に、たどった CNAME を覆う RRSIG も `cname_answer_rrs` に積む。DO=0 のクライアントには `DnssecValidation.apply` がこれまでどおり剥がす。
- `DnssecValidation.evaluate` は、質問の名前から CNAME を順にたどり、各ホップの CNAME RRset、最終の RRset (無ければ最後の名前についての否認) を、それぞれ別の Chain で検証する。RFC 4035 §5 のとおり、クライアントが頼るすべての RRset を検証する。
- 全体の状態は各ホップのうち最も悪いもの (bogus > indeterminate > insecure > secure)。すべて secure のときだけ AD を立てる。
- `dnssec_max_sig_verify` は 1 解決全体の予算なので、ホップをまたいで共有する (KeyTrap)。
  - **2026-11-03 訂正**: 各ホップの Chain は root の DNSKEY、TLD の DS と DNSKEY、未署名の委任の DS 不在の証明をそれぞれやり直し、そのたびに予算を使っていた。ADR-067 の未署名証明は 1 ホップで 5 回ほど使うので、未署名のゾーンをまたぐ CNAME が 7 回の `lightsail.aws.amazon.com` は 8 回 × 5 回 = 40 回で 32 回を超え、bogus (`sig_verify_exceeded`) の SERVFAIL になった (fbc4656 の配備から)。`DnssecValidation.evaluate` は 1 解決の中で検証の結果を記憶し (キーは正規形のバイト列、RRSIG、鍵の集合。キャッシュで減っていく TTL は除く)、同じ検証には記憶した結果を返して数えない (`Chain.apply_verify(counted: false)`)。予算は異なる検証の回数を数えるので、KeyTrap の上限としての意味は変わらない。この名前は 7 回で済む。
- 否定応答のキャッシュは CNAME 鎖とその RRSIG を保存し、ヒットで鎖ごと返す (Phase 6 spec R-17 (b) を前倒し)。そうしないと、ヒットした応答の否認を元の qname について確かめることになる。

**関連**: ADR-043 (訂正)、ADR-067、Phase 6 spec B-3、`pure/iterative/state_machine.rb`、`shared/dnssec_validation.rb`、`shared/cache_write.rb`。

### ADR-069: 検証の後でキャッシュする (判定結果・TTL の上限・bad cache)

**背景**: ADR-040 は「secure のみ cache」としたが、実装は状態機械の `:done` (検証の前) で `:indeterminate` のまま回答キャッシュに書き、ADR-043 の「hit 毎に再検証」で正しさを保っていた。キャッシュの TTL はワイヤの TTL を `positive_max_ttl` で切るだけで、RRSIG の Original TTL や有効期限で頭打ちにしていなかった (RFC 4035 §5.3.3。署名者が 60 秒で署名したものを攻撃者が TTL 86400 で再生すると、その間残る)。設計レビュー (Phase 6 spec R-11 / R-13) で指摘された。

**決定**:
- **検証の後に書く**: DNSSEC 有効時、クライアントの質問のキャッシュミスを解決したリーダーは、その場で書かず coalescing の枠 (`:deferred_key`) を開けたまま返し、`finalize_dnssec` が検証の後に書く (3 エンジンとも。Fiber は `Cache#resolve` / `#fail`、Ractor は `[:put]` / `[:iterate_failed]`、SyncDriver は `@cache.put`)。待っている fiber は検証済みのエントリを受け取る。例外で抜けても枠は必ず閉じる。
- **判定結果を持つ**: `secure` / `insecure` はその `dnssec_state` で書き、**ヒット時は検証し直さない** (`DnssecValidation.cached_result`)。ADR-043 の「hit 毎に再検証」を置き換える。`bogus` と時間切れ (ADR-067 の R-44) は書かない。
- **TTL の上限**: 判定結果付きのエントリの TTL は、受信 TTL、上限 (`positive_max_ttl` / 否定は SOA と `negative_max_ttl`)、エントリが持つすべての RRSIG の Original TTL と有効期限までの残り秒数の最小値 (`CacheWrite.rrsig_capped_ttl`)。
- **`:indeterminate` のエントリ**: DS / DNSKEY の副解決は検証前の結果をそのまま書く (Chain が自分で検証する)。CD=1 の答えも検証していないので `:indeterminate` で書く (spec は「書かない」としていたが、coalescing の待ち手を失敗させずに済み、後の CD=0 のヒットが必ず検証するので安全なのでこちらを採った)。クライアントの CD=0 のクエリがこれにヒットしたら、その場で検証し、`secure` / `insecure` ならその状態で書き戻す。
- **bad cache (FiberEngine のみ)**: `bogus` の質問を 60 秒覚える (`Pure::DNSSEC::BadCache`、RFC 4035 §4.7、容量 10,000 の LRU)。ヒットしたら上流に行かず、覚えた EDE 付きの SERVFAIL を返す (`meta[:cache] = "bad"`)。CD=1 は見ない。`flush_cache` と trust anchor の再読込で空にする。応答はあっても無くても同じなので、Ractor と SyncDriver は持たない。
- **ヒットした答えを書き直さない**: 以前は `:done` でヒットした答えも書き直していた (判定結果が消える) ので、リーダーのミスだけが書く。
- **DNSSEC の取得は coalescing の枠を取らない**: リーダーは検証が終わるまで枠を開けたままにするので、検証中の取得が同じキーを引くと (ゾーンの DNSKEY や DS をクライアントが直接引いたとき、Chain は同じ DNSKEY を取りに行く) 自分の枠を待って止まった。DS / DNSKEY の取得は読み取りだけでキャッシュを引き (Fiber は `coalesce: false` で `Cache#get`、Ractor は `:peek`)、結果は枠を持たずに書く。枠を失敗させるのは持ち主だけ。Fiber の待ち手は期限 (R-44) で待ちを打ち切る。B-5 のコミットへの自動セキュリティレビューで判明し、直した。
- **trust anchor の再読込 (ADR-066) で、判定結果に依存するものをすべて捨てる**: 回答キャッシュ、aggressive NSEC キャッシュ、bad cache。古い anchor で secure / insecure とした答えを、そのまま使い続けないため (同じレビューの指摘)。

**関連**: ADR-040 (訂正)、ADR-043、ADR-067 / ADR-068、Phase 6 spec B-5、`shared/cache_write.rb`、`shared/dnssec_validation.rb`、各エンジンの iterator / `sync_driver.rb`、`pure/dnssec/bad_cache.rb`。

### ADR-070: キャッシュの rank (グルーと回答を分ける)

**背景**: 紹介応答の additional にあるグルーと、sidequery で得た NS のアドレスは、回答キャッシュと同じキー `(名前, A/AAAA, IN)` に、回答と同じ扱いで入っていた。グルーは親ゾーンが付けた未検証のデータで、RFC 2181 §5.4.1 では権威応答より信頼度が低い。それなのに、クライアントがその名前を引けばそのまま答えになり (RRSIG を持たないので DNSSEC 有効時も insecure で返る)、すでにある権威応答のエントリを上書きもできた。設計レビュー (Phase 6 spec R-16) で指摘された。

**決定**:
- `Pure::Cache::Entry` に `rank` (`:answer` / `:glue`) を足す。`:cache_put` が運ぶ A/AAAA (グルーと sidequery の結果) は `CacheWrite.ns_entry` が `:glue` にする。委任の NS RRset は今までどおり `:answer`。
- `:cache_lookup` に 4 番目の要素 `accept_glue` を足す。真になるのは sidequery (NS のアドレス) の参照だけで、クライアントの質問と CNAME の行き先は偽。3 エンジンのドライバは偽のときグルーを無いものとして扱う (Fiber の `Cache#lookup` はグルーをヒットにせず、リーダーとして解決させる)。`closest_delegation` は今までどおりグルーも使う。
- `LRU#put` は、期限内の `:answer` を `:glue` で上書きしない。`:answer` は `:glue` を上書きできる。
- DNSSEC の有効・無効にかかわらず適用する。結果として、NS のホスト名をクライアントが引くと、初回は上流に問い合わせる。

**関連**: ADR-069、Phase 6 spec B-6、`pure/cache/entry.rb`、`pure/cache/lru.rb`、`shared/cache_write.rb`、`pure/iterative/state_machine.rb`、各エンジンの iterator。

### ADR-071: クライアントへの UDP 応答を受け取れる大きさに切り詰める

**背景**: ADR-042 は上流の TC=1 を TCP で取り直す方向だけを入れ、クライアントへの方向は別タスクにしていた。そのまま、3 エンジンとも UDP 応答をクライアントのバッファにかかわらず丸ごと送り、TC も立てなかった (`response_skeleton` の `tc: 0` 固定、`limits.max_response_bytes_*` は未使用)。フォワーダは上流の TC=1 を TC=0 に書き換えてキャッシュしていた (Phase 6 spec R-21)。

**決定**:
- pure 層の `Pure::Wire.fit_udp(bytes, query, limits)` がエンコード済みの応答を受け、収まればそのまま、収まらなければ切り詰めた応答を返す。上限は、クエリに EDNS があれば `min(max(udp_size, 512), limits.max_response_bytes_edns)` (RFC 6891 §6.2.5: 512 未満は 512 とみなす)、無ければ `limits.max_response_bytes_no_edns` (512)。
- 超えた応答は header と question と OPT だけを残し、answer / authority / additional を空にして TC=1 を立てる。セクションの途中では切らない (半端な RRset は無いより悪い。Unbound も同じ)。クライアントは TCP で取り直す (RFC 2181 §9、RFC 7766 §5)。
- 通すのは UDP の送信箇所だけ (Fiber `Listener#respond_udp`、Ractor listener の ResolveReply 送信、SyncDriver `handle_udp`)。TCP / DoT / DoH は全体を返す。Ractor listener は `limits:` を受け取るようにした。
- フォワーダは上流の TC を `relay_response` でそのまま渡し、`CacheWrite.build_answer_entry` は TC=1 の応答をキャッシュしない。
- `max_rrs_per_message` は使わない。送る側はバイト数で切れば足りる。既存の設定が読めるようキーは残す。

**2026-12-30 訂正**: 切り詰めの判定は正しかったが、判定に使う応答が大きすぎた。`Codec.encode` は名前を圧縮していなかったので、圧縮すれば 191 バイトの応答 (47 バイトの名前に A 8 件) が 551 バイトになり、EDNS の無いクライアントに TC=1 の空の応答として届いていた。TCP で取り直さない経路のクライアント (Tailscale 経由の iOS) では名前解決そのものが失敗した。この ADR より前は 512 を超えても丸ごと送っていたので、表に出なかった。ADR-075 で encoder が名前を圧縮するようにした。

**関連**: ADR-042 (訂正)、ADR-075、Phase 6 spec C-6、`pure/wire/truncation.rb`、`pure/forwarding/forwarder.rb`、`shared/cache_write.rb`、`test/engines/conformance/test_udp_truncation.rb`。

### ADR-072: FiberEngine の権威 IP ごとの同時問い合わせ上限と、上流待ちの期限

**背景**: 設計 §9.3.4 の fetch limit (`per_ns_inflight`、既定 4) は RactorEngine の `FetchLimiter` にしか無かった。本番の FiberEngine には横断の頭打ちが無く、ランダムなサブドメインを大量に引かれると (名前が毎回違うので coalescing も効かない)、応答の遅い権威 1 台に fiber と上流ソケットが積み上がり、fd 予算 (`LimitNOFILE=8192`) を超えると `accept` が EMFILE を投げた。リスナはその例外を拾わずに待受を閉じ、そのポートはプロセスが生きている間戻らなかった (Phase 6 spec R-28、どちらもテストで再現した)。DoT のプールの空き待ちにも期限が無かった (ADR-045 の訂正)。

**決定**:
- `Engines::Fiber::FetchLimiter` を新設する。権威 IP (ポートなし、Ractor と同じ単位) ごとに `Async::Semaphore(per_ns_inflight)`。`:query_ns` をこれで囲み、空き待ちは `upstream_timeout_ms` と解決全体の残り時間 (ADR-067 の R-44) の短いほうで打ち切る。打ち切ったらそのサーバの失敗として状態機械に返し、状態機械は次のサーバへ進む。打ち切ったら問い合わせない。表は `MAX_SERVERS` (10,000) を超えたら、誰も持っていない・待っていないものから LRU で捨てる。
- `DotPool#query` の空き待ちは `acquire_timeout:` で打ち切る (ADR-045 の訂正)。
- `Listener#run` は `Errno::EMFILE` / `ENFILE` で待受を閉じず、`ACCEPT_BACKOFF` (100 ms) 待って続ける。`listener.accept_failed` (warn) は 1 秒に 1 回まで。

**関連**: ADR-045 (訂正)、ADR-053、ADR-067、Phase 6 spec C-3 / C-4、`engines/fiber/fetch_limiter.rb`、`engines/fiber/dot_pool.rb`、`engines/fiber/listener.rb`、`engines/ractor/fetch_limiter.rb`。

### ADR-073: 既定エンジンを fiber にする

**背景**: `Config.build` は `engine` を省略すると `"ractor"` を選んでいた。本番 (vanadium) は FiberEngine で動いており、Phase 5 の DoH / ADoT は Fiber 限定 (ADR-056 / ADR-062)。一方 RactorEngine は、安全網として設計した Supervisor が一度も起動されておらず (ADR-021 の訂正)、Ractor が死んでも再生成されない。設定を省略しただけで、本番で使っていない、監視も無いエンジンが選ばれる状態だった。設計レビュー (Phase 6 spec R-29) で指摘された。

**決定**: 既定エンジンを `"fiber"` にする。RactorEngine は `engine: ractor` (または `--engine ractor`) を明示したときだけ使い、起動時に `driver.ractor_unsupervised` を warn で 1 回出す。Ractor の挙動自体は変えない。正しさに関わる修正 (pure / shared 層とその呼び出し側) は今後も Ractor に入れるが、運用の安全網 (Supervisor の起動、`receive_for` の空回り、上流 TCP の connect timeout、制御面 Ractor の inbox) は Ractor を本番で使う予定ができたときに別 spec で扱う。

**影響**: `engine` を省略していた設定は Fiber で起動するようになる。`listen.doh` / `upstream.adot` を `engine` 省略で書いた設定は、これまで設定エラーだったが起動するようになる。`engine: ractor` を明示した設定は変わらない。

**関連**: ADR-021 / ADR-022 (訂正)、ADR-056、ADR-062、Phase 6 spec §4 判断 1、`shared/config.rb`、`engines/ractor/engine.rb`、`docs/ractor-engine.md`。

### ADR-074: 制御面の整理 (set_config は確認だけ、token_file 未設定なら認証なし)

**背景**: 制御面は Web UI (carbuncle-web) から使う前提で作られていたが、carbuncle-web はデプロイしておらず予定も無い。実際に使うのは管理者の CLI だけである。その前提のまま残っていた部分が、3 つ壊れていた (Phase 6 spec R-34、R-35、R-41)。
- `set_config` は `policy` / `logging` / `telemetry` の差分を「受理」して `applied` に返していたが、実際に起きるのは `policy` の再読込だけで、新しい値はどれも反映されなかった。検証もトップレベルの型だけで、存在しないブロックリストや不正な limits を通した。
- `get_config` は `control` セクションを `{token: "******"}` で丸ごと置き換えていたので、その出力を送り返すと必ず `control` が差分になった。
- `control.token_file` が未設定でもトークンをメモリ内に作り、認証を有効にしていた。誰もトークンを読めないので、制御面は使えなかった。

**決定**:
- `set_config` は検証と差分の確認だけにする。送られた設定を起動時と同じ `Config.validate!` と `Config.build` に通し (ブロックリストを読むので `Thread` で実行し、fiber はその完了を待つ)、例外は `-32003 validation_failed` にする。現在の設定と差分があれば、どのキーでも `-32002 restart_required` (`data.fields` に差分のあるトップレベルキー) を返す。差分が無ければ `{accepted: true, applied: []}`。`HOT_RELOADABLE` は消した。ブロックリストの中身の更新は `reload_policy` と定期再読込のまま。
- 差分は両側の `control.token` を伏せて比べる (トークンは起動時に生成するもので、設定から読まない)。`get_config` は実際の設定の `control.token` だけを伏せる。
- limits は `Config.build_limits` で検証する。既定は「1 以上の Integer」で、例外は `target_fetch_policy` (0 以上の Integer 5 個)、`max_response_bytes_*` (512〜65535)、`nsec3_max_iterations` (0 以上)、`dnssec_max_rsa_bits` (1024〜16384)。知らないキーも `ValidationError` にする (以前は `Limits.new` の `ArgumentError` で落ちていた)。
- `control.token_file` が未設定ならトークンを作らず、認証しない。ソケットのパーミッション (0660、`carbuncle:carbuncle`、親 `/run/carbuncle` は 0750) だけで守る。`Config::DEFAULT_CONTROL_TOKEN_FILE` (未使用) は消した。`--write-token PATH` は今のまま。
- `/run/carbuncle` は unit の `RuntimeDirectory=carbuncle` (`RuntimeDirectoryMode=0750`) だけで作る。tmpfiles は削除した (ADR-010 訂正)。

**契約**: `set_config` の結果とエラーの形は変わらないので `contract_version` は 1 のまま (`applied` は常に空配列になる)。`control/openapi.yaml` は説明文だけ直した。

**2026-11-02 訂正 (自動セキュリティレビュー)**: `Config.build` は payload に書かれたファイル (trust anchor、ブロックリスト、allowlist) を resolver のユーザーで開くので、最初の実装には 2 つの穴があった。(1) trust anchor のパースエラーは不明なレコード型のトークンをそのまま引用し、他の例外は `e.message` を返していたので、制御面の呼び出し元が resolver の読めるファイルの中身を一部読めた。(2) FIFO やデバイスを指せば読み込みが終わらなかった。エラーにファイルの中身を含めないようにし (`ValidationError` の文言を見直し、それ以外の例外はクラス名だけ返す)、読むのは通常ファイルだけにし、trust anchor は 1 MiB まで (`TrustAnchor::MAX_FILE_BYTES`)、ブロックリストは `policy_max_file_bytes` までしか読まない。ファイルが存在するか・パースできるかは呼び出し元に分かるが、呼び出し元は root、`carbuncle` group、トークンの持ち主に限られ、どれも resolver の設定と DB をもともと読めるので、受容する。

**関連**: ADR-010 (訂正)、ADR-025、ADR-031、Phase 6 spec F-2 / F-3、`shared/control_plane.rb`、`shared/config.rb`、`engines/{fiber,ractor}/engine.rb`、`docs/control-plane.md`、`docs/operations.md`。

### ADR-075: encoder で名前を圧縮する

**背景**: iOS 端末から tailnet 経由で使うと、Google サイトの埋め込み (`NNNN-atari-embeds.googleusercontent.com` の iframe) が白紙になった。iOS からのクエリには EDNS が無く、上限は 512 バイトになる。この名前 (47 バイト) の A 8 件の応答は、圧縮すれば 191 バイト (8.8.8.8 の実測) だが、`Codec.encode` は名前を一切圧縮しておらず 551 バイトになり、ADR-071 の `fit_udp` が回答を空にして TC=1 で返していた。クライアント側の経路 (iOS → Tailscale の DNS 転送) は TCP で取り直さず、同じ ID を UDP で送り直し続けた (pcap で確認)。名前の短い `sites.google.com` などは圧縮しなくても 512 に収まったので、iframe だけが解決できなかった。

圧縮が抜けたのは ADR-019 のとき。ADR-005 は圧縮ポインタの「展開/再構築」を `Resolv::DNS::Message` に任せる前提だったが、自前 codec では展開 (decode) だけが書かれ、再構築 (encode) は書かれなかった。ADR-071 より前は 512 を超える応答も丸ごと送っていたので、表に出なかった。

**決定**:
- `Codec.encode` は名前を圧縮する (RFC 1035 §4.1.4)。対象は question の名前、すべての RR の owner 名、NS / CNAME / PTR / SOA (MNAME・RNAME) / MX の RDATA 内の名前。RDATA 内で圧縮してよいのは RFC 1035 の型だけ (RFC 3597 §4)。
- それ以外の RDATA はそのまま書く: SRV の target (RFC 2782)、RRSIG の signer name と NSEC の next domain (RFC 4034 §3.1.7 / §4.1.1)、HTTPS/SVCB を含む `RR::Unknown`、OPT。`encode_name` / `canonical_name` / `canonical_rdata` (DNSSEC の検証と denial が使う) は非圧縮のまま。
- 照合は大文字小文字を区別する (バイト一致)。encode → decode で名前が 1 バイトも変わらず、0x20 で大小を混ぜた question を小文字の回答が指して、回答の大小が question に引きずられることも無い。小文字の question に対しては普通に圧縮が効く。
- ポインタは 14 ビットなので、オフセット 0x3FFF を超えて書いた名前は登録しない (2 度目以降も全部書く)。
- 圧縮した RDATA を持つ RR は、RDLENGTH を書いた後で埋め直す。

コストは小さい。`02_response_a.bin` の encode は 1 回 7.5µs → 9.4µs、A 8 件の応答は 3〜7% 増 (開発機、10000 回の平均)。

**却下した代替案**: `max_response_bytes_no_edns` を 512 より大きくして切り詰めを避ける。RFC 1035 §4.2.1 に反し、512 で読むクライアントに途中で切れたデータグラムを送ることになる (ADR-071 で直した状態に戻る)。圧縮しても 512 を超える応答は従来どおり TC=1 で返し、TCP で取り直さない経路の問題はそのまま残るが、それはクライアント側の問題として扱う。

**関連**: ADR-005、ADR-019 (訂正)、ADR-071 (訂正)、`pure/wire/codec.rb`、`test/pure/wire/test_codec.rb`、`test/pure/wire/test_truncation.rb`。

---

## 14. 参考実装 / 仕様

### RFC

- 1034, 1035 (DNS 基本)
- 2181 (clarifications)
- 2308 (negative caching)
- 4033-4035, 5155, 6840 (DNSSEC)
- 6891 (EDNS0)
- 7766 (TCP)
- 7873 (DNS Cookies)
- 8198 (aggressive NSEC)
- 8467 (padding)
- 8914 (Extended DNS Errors)
- 9156 (QNAME minimization)
- 9250 (DoQ)
- 9539 (unilateral opportunistic encrypted recursive-to-authoritative DNS, ADR-061)

### 既存実装

- Unbound (C、~10 万行) — recursive resolver の参照実装
- Knot Resolver (Lua + C) — モジュラー設計の参考
- PowerDNS Recursor (C++) — Lua スクリプタブル
- pi-hole (PHP + dnsmasq) — UI と blocklist 管理の UX 参考
- Blocky (Go) — モダンな pi-hole 代替

### Ruby/並行性関連

- `ruby/ruby` の `ractor.rb`
- Koichi Sasada の Ractor 関連発表
- `socketry/async` (Fiber.scheduler 実装)
- `socketry/falcon` (async ベースの Rack server)

### Ruby DNS 実装

- **`ruby/resolv` (標準添付)** — `Resolv::DNS::Message` を `Pure::Wire` の内部実装として **依存** する (ADR-005)。wire format の参照実装でもある
- `dnsruby` — Ruby で DNSSEC RR・recursive resolution を実装した数少ない例。Phase 4 の DNSSEC RR 補完と `Recursor` クラスが参考になる
- `async-dns` (socketry) — FiberEngine 設計の参考。`async` ベースの DNS サーバ実装
- net-dns — pure Ruby の DNS ライブラリ。BIND zone 形式の取り扱いの参考

---

## 15. ロードマップサマリ

```
Phase 0: 基盤 + 純粋層 + スパイク   ░░░░░░░░ (3-4w)
Phase 1: RactorEngine               ░░░░░░░░░░ (4-5w)
Phase 2: Telemetry + Control Plane  ░░░░ (1-2w)   ◀ RactorEngine + carbuncle-web で家庭内運用開始
Phase 3: FiberEngine                ░░░░░░ (2-3w)
Phase 4: DNSSEC (両 Engine)         ░░░░░░░░ (3-4w)
Phase 5: モダン拡張                 (随時)
```

Phase 0 で同期リファレンスドライバと Ractor 互換性スパイクを済ませてから RactorEngine に入る。Phase 2 と並行して別リポジトリ `carbuncle-web` の初期開発が走る (resolver 側の `control/openapi.yaml` 確定が前提)。

Phase 2 完了で RactorEngine による実用品質。Phase 3 完了で「両 Engine の比較研究」が成立。Phase 4 完了で「フル機能の full service resolver」を名乗れる。Phase 5 (特に DoQ) は RubyKaigi 2026 の HTTP/3 ネタとも地続き。

---

## 16. Phase 別 spec の書き方規則

本書 (design doc) は Phase 横断の大方針を扱う。実装着手時はこれを **上位参照点** として Phase 別の実装 spec を起こす。Phase spec の構成と本書との関係を以下に統一する。

### 配置とファイル名

- 場所: リポジトリルート (本書と同階層)
- 名前: `dns-resolver-phaseN-spec.md` (N は数字)。複数トラックを並行させる必要が出たら `dns-resolver-phaseN-<topic>-spec.md` でサフィックスを足す

### 規定される要素 (Phase spec が決め、本書が決めないもの)

Phase spec は実装者がコードに落とせるレベルまで具体化する。最低限カバーするべきもの:

1. **対象 Phase の goal** (本書 §10 の `Phase X` 節を引用 + 細分化)
2. **完了基準** (テストで検証可能な観測条件にブレークダウン)
3. **クラス・モジュール・関数のシグネチャ** (RBS 込み)
4. **メッセージプロトコル** (RactorEngine の場合) の具体的 schema
5. **設定キーの最終形** (本書 §8.1 のセクションを埋める)
6. **テストケースの一覧** (conformance / unit / fuzz harness)
7. **本書のどの ADR / Limits v0 / 列挙値に依存するか** の明示
8. **Current Status** セクション (進捗チェックリスト)

### 規定されない要素 (Phase spec で扱わない / 本書を見るべきもの)

- 横断的なアーキテクチャ判断 (Engine 抽象、契約、ADR) → 本書を更新
- リソース上限の値 → §9.5 Limits v0 を更新 (バージョン昇格は ADR 必須)
- 外部契約 (`control/openapi.yaml`、telemetry スキーマ、列挙値) → §8 を更新
- 設定 YAML のトップレベルセクション構造 → §8.1 を更新

Phase spec で大方針を覆す決定を入れたくなったら、それは本書側に新しい ADR を起こす合図。

### 既存 Phase spec の対応関係 (起案予定)

| Phase | spec ファイル名 | 主な決定対象 |
|-------|------------------|-------------|
| 0 | `dns-resolver-phase0-spec.md` | 純粋層 RBS、`Message` ツリーの最終形、同期ドライバ、Ractor 互換性スパイクの手順 |
| 1 | `dns-resolver-phase1-spec.md` | RactorEngine の全コンポーネント schema、Limits v0 の Ruby 定数化、coalescing 実装 |
| 2 | `dns-resolver-phase2-spec.md` | Telemetry / Control Plane の最終 schema、`carbuncle-web` 契約 |
| 3 | `dns-resolver-phase3-spec.md` | FiberEngine 実装、Engine 比較レポート手順 |
| 4 | `dns-resolver-phase4-spec.md` | DNSSEC RR / validator / KeyTrap 対策の test vector |
| 5 | `dns-resolver-phase5-*-spec.md` | DoT/DoH/DoQ、per-client policy 等を topic 別 |

---

## 17. Current Status

本書 (design doc) は **インタビュー完了、設計大方針として有効** の状態。実装は Phase 0 spec の起案待ち。

### 確定済み (本書で固定された決定)

- [x] gem 名・トップレベル namespace (`Carbuncle::Resolver::*`)
- [x] ~~C 拡張は当面空のまま保持~~ → 削除 (ADR-065)
- [x] テストフレームワークは Minitest、`test/` 配下
- [x] §3.2 リポジトリレイアウト
- [x] §4.1 `Message` ツリー方針、0x20 randomization 責務分担
- [x] §4.2 Effect descriptor の closed set v0 (ADR-008)
- [x] §4.3 Allowlist precedence + AdBlock 形式サブセット (ADR-009)
- [x] §4.4 サポートする DNSSEC algorithm / DS digest / Trust anchor ソース
- [x] §4.5 Cache Key / Negative cache / AD 状態キャッシュ方針 / Worker-local 整合性
- [x] §5.1 Engine#stats は即時スナップショット (詳細は Phase 2)、reload/flush/set_config は fire-and-forget
- [x] §5.1 Engine 等価性は conformance Pass/Fail 一致
- [x] §5.3 同一クエリ coalescing (ADR-011)
- [x] §8.1 設定 YAML のトップレベル構造と hot-reload 範囲
- [x] §8.2 telemetry スキーマ + 列挙値 + contract_version 連動
- [x] §8.3 IPC JSON-RPC 2.0 + token 認証 (ADR-010) + set_config 全置換
- [x] §8.3.1 Blocklist ライフサイクル (起動時 + 24h ポーリング、失敗時キャッシュ流用)
- [x] §9.3.6 KeyTrap カウンタ 3 種
- [x] §9.4.1 ログ設計 (JSON 構造化、stdout、ブロックのみ詳細)
- [x] §9.4.2 FHS パス表 / Linux のみ公式
- [x] §9.5 Limits v0 (ADR-007)
- [x] §13 ADR-007〜011 追加
- [x] §16 Phase 別 spec の書き方規則
- [x] §6 FiberEngine 実装 (Phase 3): 素 socket + `Fiber.scheduler` (ADR-028/029)、`Async::Condition` coalescing (ADR-030)、Ractor/Fiber 共有コード抽出 (ADR-031)、blocklist ローカル再読込の両 Engine 配線 (ADR-032)。conformance 3-way (sync/fiber/ractor) green
- [x] §13 ADR-028〜032 追加
- [x] §4.4 / §9.3.6 Phase 4 DNSSEC 実装 (ADR-033〜040): `Pure::DNSSEC` (validator/chain/denial/trust_anchor/managed_keys/aggressive_cache/ede/response)、`Codec.canonical_rdata`、`Wire::DnssecRR`、3 経路配線 (`Shared::DnssecValidation` + SyncDriver/Fiber/Ractor、Validator Pool 実検証)、KeyTrap 3 カウンタ消費、RFC 5011 (純粋層のみ、エンジン未接続 — ADR-036 の 2026-11-02 訂正) / aggressive NSEC / EDE。`docs/dnssec.md` 運用ガイド。pure vectors + KeyTrap fuzz green、3-way conformance は Knot DNSSEC fixture で skip-gated
- [x] §13 ADR-033〜040 追加

### 残課題 (Phase spec / 別検証で扱う)

- [ ] §12 表に残った Phase 0 スパイク項目 (resolv / OpenSSL / sqlite3 / socket の Ractor 互換性)
- [ ] Phase 0 spec の起案
- [ ] Phase 0 完了後、Limits v0 の Ruby 定数化と effect closed set の RBS 化を Phase 1 spec へ持ち越す
- [ ] Phase 2 spec で stats Hash / IPC method 引数・結果スキーマを確定し `control/openapi.yaml` を初版化
- [ ] Telemetry の partition 管理実装場所 (resolver 内 vs systemd timer) を Phase 2 spec で決定
- [ ] §8.3.1 の URL からの blocklist 取得 (`Fetcher` / `FetchCache` / ETag) と Config URL ソース対応 — Phase 4+ (ADR-032 でスコープ外と確定)
- [ ] `/metrics` (Prometheus exporter) — Phase 4+ (Phase 3 spec で確定。両 Engine 共通機能として導入)
- [ ] Phase 3 性能比較レポート (`docs/phase3-perf.md`) の Pi 実機実測 — 開発機計測で Phase 3 完了、Pi は申し送り
- [x] aggressive NSEC (ADR-038) のエンジン miss-path 接続 — 3 経路で cache miss 前の consult / secure 否認の insert を配線済み。E2E (`test/reference/test_aggressive_nsec_e2e.rb`) で到達不可 upstream に対し範囲内→上流非問い合わせ NXDOMAIN / 範囲外→上流フォールバックを検証
- [ ] Phase 4 DNSSEC の実 Knot fixture / 実ドメイン (`internetsociety.org`→AD, `dnssec-failed.org`→SERVFAIL) での conformance 実走 — テストは skip-gated で用意済み (docker/Knot のある環境で実行)

### 更新ルール (本書を変える人へ)

- 大方針を変える PR は ADR を 1 本足す
- Limits v0 を変える PR は §9.5 を `v1` 表に昇格し、ADR で差分理由を記載
- 列挙値や IPC method を増やす PR は contract_version を上げ、§8.5 互換性マトリクスにも追記
- 本セクションの「確定済み」「残課題」リストを同 PR で更新
