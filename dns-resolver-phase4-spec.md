# dns-resolver Phase 4 spec — DNSSEC 検証

> 状態: **`/sorah-spec:review` 完了・実装着手可能。** design doc §4.4 / §4.5 / §9.3.6 /
> §10 Phase 4 を基に起案し、6 バッチのインタビューで全設計を確定。`/sorah-spec:implement`
> で実装する。Phase 3 (FiberEngine) 完了済みなので、**両 Engine + 同期ドライバの 3 経路**
> に DNSSEC を載せる。

## 1. ゴール

純粋層に **`Pure::DNSSEC` 検証器**を実装し、iterative resolution に**信頼の連鎖
(chain of trust)** の検証を組み込む。検証は CPU bound な純粋関数として書き、
RactorEngine は Validator Pool Ractor で時間隔離、FiberEngine / SyncDriver は同期
呼び出しで駆動する (design doc §4.4 / §10 Phase 4)。

- trust anchor (root) から DS→DNSKEY を辿って RRSIG を検証し、応答に `secure` /
  `insecure` / `bogus` / `indeterminate` の `dnssec_state` を付ける。
- `bogus` は **fail closed** (SERVFAIL、検証失敗応答をクライアントに渡さない)。
- `secure` 応答にはクライアント可視の **AD bit** を立てる。
- **KeyTrap (CVE-2023-50387) 対策**の検証コスト hard limit を `Pure::DNSSEC` に組込む。
- 否認応答の検証: **NSEC / NSEC3**、および **aggressive NSEC (RFC 8198)** で否認の
  ローカル合成。
- **trust anchor の RFC 5011 自動更新** (root KSK ロールオーバー追従)。
- **Extended DNS Errors (RFC 8914)** を bogus/insecure 応答に付与。

本 Phase は **フル DNSSEC** をスコープに取る (上記オプション機能をすべて含む)。
design doc §10 Phase 4 の見積もり 3-4 週はこの全部込みの想定。

## 2. 完了基準

design doc §10 Phase 4 の完了基準をテスト可能な観測条件へ:

1. **`internetsociety.org`** (正しく署名されたゾーン) を解決すると応答に **AD bit が立つ**
   (3 経路すべてで)。
2. **`dnssec-failed.org`** (意図的に bogus) を解決すると **SERVFAIL** を返し、改竄応答を
   クライアントに渡さない (3 経路すべて)。
3. **未署名ゾーン** (DNSSEC 不在) は従来どおり解決でき、`dnssec_state = :insecure`、
   AD bit は立たない。
4. **KeyTrap 型細工入力**で 3 種の検証コストカウンタ (署名検証回数 / 鍵試行回数 /
   NSEC3 反復回数) のいずれかが上限に達したら **bogus 打ち切り (SERVFAIL)** になる
   (fuzz / 回帰テストで観測)。
5. **否認の secure 判定**: 署名された NXDOMAIN/NODATA を NSEC・NSEC3 双方の証明で
   `secure` 判定でき、AD bit が立つ。aggressive NSEC では、検証済み NSEC/NSEC3 範囲に
   収まる後続クエリを**上流に問い合わせず**ローカルで否認応答できる。
6. **RFC 5011**: root KSK ロールオーバーを自動追従し (追加 KSK の hold-down 経過後に
   trust anchor へ取り込む)、更新失敗時は直近成功 anchor を継続使用 + 警告ログ。
7. **EDE**: bogus 応答に Extended DNS Error (RFC 8914) コードが EDNS options で付く。
8. telemetry の `dnssec_state` 列に `secure` / `insecure` / `bogus` /
   `indeterminate` が正しく記録される (schema §4.3 既存列、スキーマ変更なし)。
9. `bundle exec rake` (clobber/compile/test/standard/steep) green。
10. design doc に Phase 4 の ADR (ADR-033〜) と §4.4/§9.3.6 の確定が反映されている。

完了基準に **載せない** もの:
- DoT / DoH / DoQ — Phase 5
- per-client policy / 複数 trust profile — Phase 5

## 3. スコープ

**含む**: `Pure::DNSSEC::Validator` + `Chain` (3 経路共有) / `Pure::Wire` の DNSSEC RR
パース補完 (DNSKEY/RRSIG/NSEC/NSEC3/DS) と `canonical_rdata` / **解決後の top-down
検証パス** (DNSKEY/DS 取得 effect + crypto 検証) / KeyTrap hard limit (既存 3 カウンタを
消費) / NSEC・NSEC3 否認検証 / **aggressive NSEC (RFC 8198)** / **RFC 5011 trust anchor
自動更新** / **EDE (RFC 8914)** / RactorEngine Validator Pool の実配線 / FiberEngine・
SyncDriver の同期検証 / trust anchor 設定読込 / `secure` のみ cache (§4.5) / AD bit 付与 /
conformance (3 経路 + Knot 署名ゾーン) / KeyTrap fuzz。

**含まない**: 新トランスポート、per-client policy、Phase 3 までの挙動変更 (DNSSEC を
オフにした既存パスは不変)。

**純粋層を変更する Phase**: Phase 1〜3 は純粋層を凍結扱いだったが、Phase 4 は design doc
§10 のとおり **`Pure::Wire` (DNSSEC RR) と `Pure::Iterative` (検証連鎖) を明示的に拡張
する**。既存の `apply_dnssec_result` / `:need_dnssec` / `State.pending_validation` の
プレースホルダを実装で埋める。

## 4. 成果物一覧

- `lib/carbuncle/resolver/pure/dnssec/validator.rb` — `Pure::DNSSEC.validate_rrset(
  canonical_rrset, rrsig, dnskey_set, now) -> :secure | :bogus` ほか。**1 RRset を
  DNSKEY 集合で検証**し、鍵を順に試して `dnssec_max_key_try` を数える。OpenSSL で
  RRSIG 署名検証 (CPU bound、純粋層可)。RactorEngine ではこの単位を Validator Pool に
  投げる。
- `lib/carbuncle/resolver/pure/dnssec/chain.rb` — **独立した検証状態機械**。
  `next_action(state) -> [:fetch …] | [:verify …] | [:done, dnssec_state] | …` と
  `apply_*` を持ち、trust anchor から当該ゾーンまで top-down に DS→DNSKEY→answer を
  辿る。鍵選択 / DS digest 照合 / NSEC(3) 否認証明はここ (pure)。各エンジンのドライバが
  解決後の 2nd パスとして回す。effect は `[:fetch_rrset, qname, qtype]` (ドライバが再帰
  resolve)・`[:verify, canonical, rrsig, dnskey_set]` (Validator)・`[:done, dnssec_state]`。
- `lib/carbuncle/resolver/pure/wire/dnssec_rr.rb` — 既存 `DnssecRR` を拡張し
  DNSKEY/RRSIG/NSEC/NSEC3/DS を構造体としてパース (現状は RR::Unknown 受け)。
- `lib/carbuncle/resolver/pure/wire/codec.rb` — `canonical_rdata(rr)` を追加 (RFC 4034
  §6.2 canonical RDATA をパース済み RR から再生成) + 上記 DNSSEC RR の decode 配線。
- `lib/carbuncle/resolver/pure/iterative/state_machine.rb` — 検証連鎖の effect
  (`:need_dnssec` ほか鍵取得) を emit し `apply_dnssec_result` を実装。
- `lib/carbuncle/resolver/shared/limits.rb` — **3 カウンタは既に揃っている**
  (`dnssec_max_sig_verify: 32` / `dnssec_max_key_try: 4` / `nsec3_max_iterations: 150`)。
  新規追加は不要で、Phase 4 はこれらを実際に消費する。値の妥当性 (特に
  `nsec3_max_iterations` の RFC 9276 整合) は review で確認。
- `lib/carbuncle/resolver/engines/ractor/validator_pool.rb` — skeleton を実検証へ。
- `lib/carbuncle/resolver/engines/ractor/iterator.rb` / `engines/fiber/iterator.rb` /
  `reference/sync_driver.rb` — 検証 effect の駆動 (Ractor は Validator Pool 経由、
  Fiber/Sync は同期 `Pure::DNSSEC.validate` 直呼び)。
- `lib/carbuncle/resolver/shared/config.rb` — `dnssec.trust_anchor` (ブートストラップ
  anchor のファイルパス、read-only) と `dnssec.managed_keys_path` (RFC 5011 管理状態の
  read-write ファイル、既定は trust_anchor 隣 or `/var/lib/carbuncle`) の検証・読込
  (`dnssec:` Hash は既存)。**`dnssec.trust_anchor` 設定時のみ DNSSEC 検証 ON**、未設定
  なら従来どおり検証なし (別 `enabled` フラグは持たない)。
- trust anchor 読込ユーティリティ — DNS presentation 形式 (root DNSKEY または DS、
  `unbound-anchor` 出力相当) のパース。IANA anchor は同梱しない (§4.4)。
- RFC 5011 自動更新器 — root DNSKEY を定期取得し各 KSK の状態 (add-pending /
  hold-down 30 日 / VALID / REVOKED) を `managed_keys_path` に永続化。更新失敗時は直近
  成功 anchor を継続使用 + 警告ログ。
- `sig/...` — 新クラスの rbs。`rake steep` green 維持。
- `test/pure/dnssec/*` — validator の test vector (アルゴリズム別・bogus・NSEC/NSEC3
  closest encloser/wildcard/opt-out・canonical_rdata ゴールデン)。
- `test/fuzz/test_fuzz_dnssec.rb` — KeyTrap 型細工ゾーンの検証コスト上限。
- `test/support/knot/` — `dnssec-signing: on` を有効化 + 署名/bogus/未署名ゾーンと
  KSK/DS をテスト trust anchor として用意。
- `test/engines/conformance/*` — 3 経路で AD / SERVFAIL / insecure の一致 + aggressive
  NSEC の上流非問い合わせ。
- `docs/dnssec.md` — フル運用ガイド: trust anchor 初期取得 (`unbound-anchor`)、config
  (`trust_anchor` / `managed_keys_path`)、有効化、RFC 5011 の挙動、サポート algo
  (Ed448 注意)、bogus/SERVFAIL トラブルシュート、EDE コードの見方。

## 5. design doc の依存先

- §4.4 (Validator API / サポート algorithm・DS digest / trust anchor 方針)、§4.5
  (secure のみ cache・DO による cache 分割は Entry 側 dnssec_state)、§9.3.6 (fail
  closed・3 カウンタ・Validator Pool 隔離・trust anchor 保護)、§10 Phase 4。
- 参考実装: `dnsruby` (DNSSEC RR + Recursor)、Unbound / Knot Resolver。

## 6. 実装ガイド (骨子)

- **検証フロー = 解決後の top-down パス (確定)**: 既存 iterative で答え RRset を得た後、
  `Pure::DNSSEC::Chain` が **trust anchor (root) から当該ゾーンまで top-down に**信頼
  連鎖を組み立てて検証する。連鎖に要る DNS レコード (各ゾーンの DNSKEY、親ゾーンの
  DS) の**取得はドライバが高レベル `[:fetch_rrset]` effect (再帰 resolve) で行い**、
  **Validator は (rrset, rrsig, dnskey 集合) の CPU bound な crypto 検証のみ**を担う
  (Validator Ractor は socket を持たないため)。
- **検証は独立状態機械 (確定)**: orchestration は `Pure::Iterative` ではなく
  **独立した `Pure::DNSSEC::Chain` 状態機械** (`next_action`/`apply_*`) に置く。各エンジン
  のドライバは「解決 → (DO 有効時) Chain 検証ループ → dnssec_state + AD 設定」を行う。
- **Validator 粒度 = 1 RRset × DNSKEY 集合 (確定)**: Validator (RactorEngine は
  Validator Pool、Fiber/Sync は同期) は `(canonical RRset, RRSIG, DNSKEY 集合)` を受けて
  鍵を順に試し `secure`/`bogus` を返す。`dnssec_max_key_try` はこの単位で数える。
  鍵選択・DS 照合・NSEC は Chain 側 (pure)。
- **trust anchor (確定)**: `dnssec.trust_anchor` にファイルパス。設定時のみ DNSSEC 検証
  が有効化される。presentation 形式の DNSKEY/DS をパース。
- **canonical RDATA = codec の再シリアライザ (確定)**: RRSIG 検証に要る RFC 4034 §6.2
  canonical 形式 (owner 小文字・RDATA 内ドメイン名を小文字化 & 非圧縮・RR を canonical
  RDATA 順でソート) を、**パース済み RR 構造体から再生成する `Codec.canonical_rdata(rr)`**
  を追加する。validator はこれで RRset の canonical wire 形を組んで署名検証する。
- **アルゴリズム/digest**: §4.4 v0 表 (algo 8/10/13/14/15/16、DS digest 2/4) をそのまま。
  それ以外は insecure 扱い (downgrade リスクを設計判断として受容)。**Ed448 (#16) は含める**
  が、実装時に Ruby 4.0 OpenSSL の対応を確認し、未対応なら**その algo を insecure
  フォールバック** (検証せず treat as unsigned) にして docs に明記。
- **RFC 5011 (確定)**: `dnssec.trust_anchor` をブートストラップに、管理状態は別の
  read-write `dnssec.managed_keys_path` に永続化 (再起動で hold-down 進捗を保持)。
  hold-down 30 日、更新失敗は直近成功 anchor 継続 + 警告。
- **EDE = DNSSEC 理由コードのみ (確定)**: bogus/SERVFAIL 時に EDNS options で EDE
  6 (DNSSEC Bogus) を基本に、判明時は 7 (Signature Expired) / 8 (Not Yet Valid) /
  9 (DNSKEY Missing) / 10 (RRSIGs Missing) を付与。`Edns.options` にエンコード。
  denylist ブロック等 DNSSEC 以外の EDE は本 Phase 対象外。
- **KeyTrap 上限**: 3 カウンタ (`dnssec_max_sig_verify`=32 / `dnssec_max_key_try`=4 /
  `nsec3_max_iterations`=150) は**既に Limits v0 にある**。Phase 4 はこれらを実際に
  数えて上限超過で bogus 打ち切りにする。値の見直し可否は review。
- **Chain の fetch effect (確定)**: Chain は高レベル `[:fetch_rrset, qname, qtype]` を
  emit し、ドライバが通常の**再帰 resolve (cache + iterative)** で満たす。検証パス内の
  fetch は **入れ子の DNSSEC 検証を起こさない** (検証内フラグ。Chain 自身がそれらを
  検証する)。crypto は別 effect `[:verify, canonical_rrset, rrsig, dnskey_set]` →
  Validator。
- **DO bit (確定)**: `dnssec.trust_anchor` 設定時は**メイン解決・検証 fetch とも全上流
  クエリで DO=1** を立てる (RRSIG/NSEC/DNSKEY を持ち帰らせる)。メイン応答に RRSIG が
  付くので再取得不要。
- **CD/AD bit = RFC 標準 (確定)**: DO に関係なく**常に検証**し、`bogus` は誰に対しても
  **SERVFAIL** (非-DO クライアントも保護)。**AD** は `secure` かつクライアントクエリの
  DO=1 または AD=1 のときのみ立てる。**CD=1** なら検証をスキップして素通し
  (dnssec_state=indeterminate・AD なし)。`response_skeleton` の `ad:0` を検証結果に
  応じて設定するよう拡張。
- **否認証明 = フル (確定)**: NSEC / NSEC3 とも RFC 4035/5155/7129 準拠の完全な証明
  (NXDOMAIN の closest encloser 証明、wildcard 存在/不在証明、NSEC3 opt-out で未署名
  委任を insecure)。NSEC3 反復は `nsec3_max_iterations` 超で bogus。
- **aggressive NSEC = negative cache 拡張 (確定)**: 既存 Pure::Cache の negative
  エントリ機構を拡張し、検証済み NSEC/NSEC3 RR と範囲を保持。cache miss 時に上流前へ
  範囲を引いて NXDOMAIN/NODATA をローカル合成 (RFC 8198)。既存 cache 経路に乗せる。
- **Validator プロトコル = canonical bytes + パース済み鍵 (確定)**:
  `[:validate_rrset, canonical_rrset_bytes, rrsig(Data), dnskey_set(Array<Data>),
  requester] -> [:secure] | [:bogus, reason]`。全て shareable。`dnssec_max_sig_verify`
  / `dnssec_max_key_try` のカウントは Validator 内。Fiber/Sync は
  `Pure::DNSSEC.validate_rrset(...)` を同期直呼び。RactorEngine は Validator Pool へ投げ、
  暴走は既存 Supervisor が kill。
- **cache**: `secure` のみ書き、`bogus`/`indeterminate` は書かない、`insecure` は
  `dnssec_state=:insecure` で書く (§4.5)。`Entry.dnssec_state`/`rrsig` 既存。

## 7. テスト計画

- **`Pure::DNSSEC` 単体 test vector** (`test/pure/dnssec/*`): アルゴリズム別 (8/10/13/
  14/15/16) の secure、改竄 → bogus、期限切れ/未来署名、未署名 → insecure、NSEC・NSEC3
  の否認証明 (closest encloser / wildcard / opt-out)、`canonical_rdata` のゴールデン。
  `Pure` なので engine 非依存。キャプチャ済み署名応答を fixture 化。
- **KeyTrap fuzz/回帰** (`test/fuzz/test_fuzz_dnssec.rb`): 多数鍵・署名・高 iterations の
  細工入力で 3 カウンタ (`dnssec_max_sig_verify` / `dnssec_max_key_try` /
  `nsec3_max_iterations`) の打ち切り → bogus を観測。
- **3-way conformance (オフライン)** (`test/engines/conformance/*`): `test/support/knot/`
  の Knot fixture で **dnssec-signing を有効化**した署名ゾーン (secure)、署名を改竄した
  bogus ゾーン、未署名ゾーン (insecure) を用意。**Knot の KSK/DS をテスト用 trust
  anchor** にして SyncDriver/Fiber/Ractor の 3 経路で AD bit / SERVFAIL / insecure の
  一致を確認。aggressive NSEC は 2 回目クエリで上流非問い合わせを確認。
- **実ドメイン live smoke** (手動・非 CI): `internetsociety.org` → AD、
  `dnssec-failed.org` → SERVFAIL。完了基準 1/2 の最終確認 (rake には組み込まない)。
- 既存全テスト + fuzz green。`rake` (clobber/compile/test/standard/steep) green。

## 8. ADR 候補 (design doc に追記、ADR-033 から採番)

- **ADR-033**: DNSSEC 検証 = 解決後の独立 `Pure::DNSSEC::Chain` 状態機械による top-down
  パス。鍵取得は高レベル `[:fetch_rrset]` (ドライバが再帰 resolve)、crypto は Validator。
- **ADR-034**: Validator 粒度 = 1 RRset × DNSKEY 集合。KeyTrap 3 カウンタを Validator/
  Chain で消費 (既存 Limits 値 150/32/4 を維持・値の ADR 不要)。
- **ADR-035**: サポート algorithm (8/10/13/14/15/16) / DS digest (2/4) と downgrade
  リスク受容。Ed448 #16 は OpenSSL 未対応時 insecure フォールバック (§4.4 確定)。
- **ADR-036**: trust anchor = `dnssec.trust_anchor` 設定時のみ有効、RFC 5011 管理状態は
  read-write `dnssec.managed_keys_path` に永続化 (hold-down 30 日、失敗時継続+警告)。
- **ADR-037**: canonical RDATA は codec の `canonical_rdata(rr)` 再シリアライザ
  (RFC 4034 §6.2)。
- **ADR-038**: aggressive NSEC (RFC 8198) を既存 negative cache の拡張で実装。
- **ADR-039**: EDE (RFC 8914) は DNSSEC 理由コードのみ (6 + 7/8/9/10) を `Edns.options`。
- **ADR-040**: CD/AD/DO は RFC 標準 (DO 無関に検証・bogus は全員 SERVFAIL・AD は secure
  & DO/AD・CD=1 で素通し)。
- 採番は design doc 追記時に最終確認 (衝突あれば繰り上げ)。`dnssec_state` 列・enum は
  既存 (telemetry schema §4.3、contract_version 据え置き)。

## Current Status

**実装完了 (Implementation complete)。** チェックリストの実装項目はすべて完了し、
`bundle exec rake` (clobber/compile/test/standard/steep) green。残るは
デプロイ後・手動の本番確認 (`internetsociety.org`→AD / `dnssec-failed.org`→SERVFAIL)
と、後続に送った 2 点 (aggressive NSEC の engine miss-path 接続 / 実 Knot fixture での
3-way conformance 実走) のみ。詳細は下記 Updates と design doc §17。

**2026-11-02 訂正**: RFC 5011 自動更新器は engine に接続されていなかった。該当項目を
未完了に戻した (Updates の 2026-11-02、design doc ADR-036 の訂正)。

### 実装チェックリスト

- [x] `Pure::Wire::DnssecRR` に DNSKEY/RRSIG/NSEC/NSEC3/DS の構造体 + codec decode 配線。
- [x] `Codec.canonical_rdata(rr)` (RFC 4034 §6.2、パース済み RR から再生成) + ゴールデン。
- [x] `Pure::DNSSEC.validate_rrset(canonical, rrsig, dnskey_set, now)` (鍵集合検証、
      `dnssec_max_sig_verify`/`dnssec_max_key_try` カウント、OpenSSL)。
- [x] `Pure::DNSSEC::Chain` 状態機械 (top-down、`[:fetch_rrset]`/`[:verify]`/`[:done]`、
      DS digest 照合、NSEC/NSEC3 フル否認証明、`nsec3_max_iterations` 上限)。
- [x] trust anchor ローダ (presentation 形式 DNSKEY/DS) + Config
      `dnssec.trust_anchor`/`dnssec.managed_keys_path` 検証・読込。設定時のみ検証 ON。
- [x] 上流クエリ DO=1 (DNSSEC 有効時)、CD/AD bit = RFC 標準、`response_skeleton` の AD
      を検証結果で設定。
- [ ] RFC 5011 自動更新器 (root DNSKEY 定期取得、KSK 状態を `managed_keys_path` に永続、
      hold-down 30 日、失敗時継続+警告)。**2026-11-02 に未完了へ戻した**: 純粋層の状態機械
      (`ManagedKeys`) だけで、engine への接続 (定期取得→update→保存) が未実施だった
      (ADR-036 訂正)。
- [x] aggressive NSEC: negative cache (LRU) を拡張し検証済み NSEC/NSEC3 範囲を保持・合成。
- [x] EDE (RFC 8914) 6+7/8/9/10 を `Edns.options` にエンコード。
- [x] エンジン配線: 各ドライバが解決後に Chain パスを駆動。RactorEngine の Validator Pool
      を実検証へ、Fiber/Sync は `Pure::DNSSEC.validate_rrset` 同期直呼び。
- [x] `sig/` に新クラスの rbs、`rake steep` lenient green。
- [x] テスト: `test/pure/dnssec/*` vectors、`test/fuzz/test_fuzz_dnssec.rb`、Knot 署名
      stub の 3-way conformance、aggressive NSEC、(実ドメイン live は手動)。
- [x] `docs/dnssec.md` フル運用ガイド。
- [x] design doc 更新: ADR-033〜040 追記、§4.4/§9.3.6 確定反映、§17 Current Status。
- [x] `bundle exec rake` (clobber/compile/test/standard/steep) green。
- [ ] (デプロイ後・手動) `internetsociety.org`→AD / `dnssec-failed.org`→SERVFAIL を本番確認。

### Updates

- 2026-06-15: `/sorah-spec:review` 完了 (6 バッチ)。フル DNSSEC スコープで全設計を確定。
  起案時の誤り (KeyTrap 3 カウンタ欠如) を訂正 (3 つとも Limits v0 に既存)。実装着手可能。
- 2026-06-16: チェックリスト 1 完了。`Pure::Wire::DnssecRR` に DNSKEY/RRSIG/NSEC/NSEC3/DS
  を `Data.define` 構造体として実装し、wire decode/encode・type bitmap (RFC 4034 §4.1.2)
  parse/encode・key_tag (RFC 4034 App.B) を追加。`Codec.decode_rr`/`encode_rr` に 5 型を
  配線 (これまで `RR::Unknown` 受けだった)。RRSIG signer_name / NSEC next_domain は
  canonical 判断のため decode 時は小文字化せず保持 (`lowercase: false`)。
  `test/pure/wire/test_dnssec_rr.rb` で roundtrip・key_tag 既知値 (2068)・multi-window
  bitmap を検証 (8 例 green)、既存 codec テストも green。
- 2026-06-16: チェックリスト 2 完了。`Codec.canonical_rdata(rr)` を実装 (RFC 4034 §6.2)。
  **RFC 6840 §5.1 の訂正を反映**: NSEC の next domain name は小文字化せず、RRSIG の
  signer name は小文字化する。NS/CNAME/SOA/PTR/MX/SRV の embedded name は小文字化、
  DNSKEY/NSEC3/DS/TXT/A/AAAA は名前を持たないので RDATA そのまま、Unknown は raw rdata。
  ドキュメントは docs/ に RFC 4034/4035/5011/5155/6840/8198/8914/9077 を配置済み
  (RFC website は bot を弾くため手動取得)。downcasing 有無のゴールデンテストを追加 (green)。
- 2026-06-16: チェックリスト 3 完了。`Pure::DNSSEC` (`pure/dnssec/validator.rb`) を実装。
  `validate_rrset(canonical_rrset_bytes, rrsig, dnskey_set, now, limits:, budget:)` →
  `[:secure]` / `[:bogus, reason]`。RFC 4035 §5.3 手順: 時刻検証 (RFC 1982 serial 比較)、
  signer/algo/key_tag/ZONE フラグ/非 REVOKE で候補鍵を選別、OpenSSL で検証。
  algo 8/10 (RSA, RFC 3110 鍵)、13/14 (ECDSA, 生 r‖s→DER 変換)、15/16 (Ed25519/Ed448,
  `new_raw_public_key`)。**この環境では Ed448 も OpenSSL 対応**を確認 (`algorithm_supported?`
  で実行時判定、未対応なら Chain が insecure フォールバックする方針)。KeyTrap 対策:
  per-RRset `dnssec_max_key_try`、resolution 横断の `dnssec_max_sig_verify` を `Budget`
  オブジェクトで計上 (超過で `:key_try_exceeded`/`:sig_verify_exceeded` bogus)。
  `signed_data`/`rrset_canonical_bytes` (RR(i) 組立・wildcard owner・canonical ソート・
  重複除去) と `ds_digest`/`ds_matches?` (RFC 4034 §5.1.4、digest 2/4) も実装。
  reason 記号は EDE (項目9) 7/8/9/10 に対応させる。OpenSSL で独立に署名した入力で
  6 アルゴリズムの secure、改竄/期限切れ/未発効/鍵不一致/予算超過/試行上限を検証 (green)。
- 2026-06-16: チェックリスト 5 完了。`Pure::DNSSEC::TrustAnchor` (`pure/dnssec/trust_anchor.rb`)
  を実装: presentation 形式 (DNSKEY/DS) を `;` コメント・`( )` 継続対応でパースし、
  zone ごとに `Anchors` (frozen, shareable) を返す。IANA anchor は同梱しない (§4.4)。
  Config に `dnssec` (`Dnssec` Data: trust_anchor / managed_keys_path / enabled?) を追加。
  **`dnssec.trust_anchor` 設定時のみ enabled** (ADR-036)、ファイル不在/パース失敗は
  `ValidationError`、`managed_keys_path` 既定は anchor 隣の `carbuncle-managed-keys.json`。
  root KSK-2017 DS のパース・multiline・Config 統合 (enabled/disabled/不在/カスタム path)
  を検証 (green)、既存 config テストも green。
- 2026-06-16: チェックリスト 9 完了 (順序前倒し、自己完結のため)。`Pure::DNSSEC::EDE`
  (`pure/dnssec/ede.rb`) を実装。EDNS option 15、DATA = INFO-CODE(2)‖EXTRA-TEXT (RFC 8914)。
  bogus reason → INFO-CODE マップ (7/8/9/10、それ以外は 6 DNSSEC Bogus / ADR-039)。
  `option_for(reason)` / `option(code, extra_text:)` / `parse(opt)`。reason 対応・
  エンコード・codec ラウンドトリップ・非 EDE 拒否を検証 (green)。
- 2026-06-16: チェックリスト 4 **一部** (否認証明サブコンポーネント完了)。
  `Pure::DNSSEC::Denial` (`pure/dnssec/denial.rb`) を実装。canonical 名順序 (RFC 4034
  §6.1)・covers/wrap 判定、NSEC 否認 (RFC 4035 §5.4: NODATA / NXDOMAIN + closest encloser
  + wildcard 証明)、NSEC3 否認 (RFC 5155 §8: IH ハッシュ §5・base32hex・closest encloser
  proof §8.3・NODATA §8.5・NXDOMAIN §8.4・**DS opt-out → insecure** §8.6)、
  `nsec3_max_iterations` 上限超で bogus。**RFC 5155 Appendix A のハッシュベクトル**
  (`H(example)=0p9mhave…`) で nsec3_hash/base32hex を独立検証。NSEC/NSEC3 の
  NODATA/NXDOMAIN/wildcard 欠如/opt-out/iterations cap を検証 (green)。
  **残: Chain オーケストレーション本体** (trust anchor→root→ゾーンの top-down DS→DNSKEY
  連鎖、`[:fetch_rrset]`/`[:verify]`/`[:done]` effect、apex DNSKEY を DS 照合で確立)。
  validator/denial/ds_matches の部品は揃ったので、Chain はそれらを束ねる状態機械。
- 2026-06-16: チェックリスト 4 **完了**。`Pure::DNSSEC::Chain` (`pure/dnssec/chain.rb`)
  を実装 (ADR-033、`Pure::Iterative` と同じ関数型 `State`/`next_action`/`apply_*`)。
  trust anchor(root)→signer ゾーンへラベル境界ごとに top-down: 各境界で DS を取得・
  検証 (`[:verify]`)→DS 照合鍵で DNSKEY RRset を検証して確立、DS が認証否認されたら
  以降 insecure (NS あり DS なしの委任)。effect は `[:fetch_rrset, name, type]` /
  `[:verify, label, canonical, rrsig, dnskey_set]` / `[:done, dnssec_state, reason]`。
  最終的に answer (positive) を確立鍵で検証、または denial (negative) を RRSIG 検証後に
  `Denial` で構造検査。resolution 横断の `dnssec_max_sig_verify` を emit verify 数で上限。
  テスト用ヘルパ `test/support/dnssec_signer.rb` で **実 ECDSA 鍵の署名済み root→example
  2階層**を構築し、スタブドライバ + 実 `validate_rrset` で統合検証: secure 正引き /
  改竄→bogus / 未署名委任→insecure / DS 不一致→bogus / NXDOMAIN→secure (5 例 green)。
  現状の制約: 単一 answer RRset (CNAME 連鎖の複数ゾーンは後続)、境界は per-label 降下
  (cut 間 ENT は NODATA-DS で continue 扱い)。
  **2026-11-02 訂正**: 「cut 間 ENT は continue 扱い」は実装されていなかった。DS の NODATA は
  NS ビットを見ずにすべて未署名の委任 (insecure) とされ、ENT の NODATA 証明 (覆う NSEC の next が
  子孫) は認識されずに bogus になっていた。Phase 6 spec B-2 で直した (ADR-067)。
- 2026-06-16: チェックリスト 11 完了。新 DNSSEC クラスの rbs を追加
  (`sig/.../pure/wire/dnssec_rr.rbs` 更新、`codec.rbs` に canonical_rdata/canonical_name、
  `sig/.../pure/dnssec/{validator,trust_anchor,ede,denial,chain}.rbs` 新規、
  `config.rbs` に `Config::Dnssec` + `dnssec` reader + `build_dnssec`)。既存規約に倣い
  Data 構造体は `< Data` + attr_reader + `self.new`、module_function は `def self?.`、
  crypto/OpenSSL 周辺は untyped。`rake steep` (lenient) **No type error detected** を維持
  (Steepfile 変更不要・openssl ライブラリ追加も不要)。
- 2026-06-16: チェックリスト 7 完了。`Pure::DNSSEC::ManagedKeys` (`pure/dnssec/managed_keys.rb`)
  を実装。RFC 5011 §4 状態機械 (Start/AddPend/Valid/Missing/Revoked/Removed と
  NewKey/AddTime/KeyRem/KeyPres/RevBit/RemTime)。鍵同一性は (algorithm, public_key) で、
  REVOKE で key_tag が変わっても追従。`update_zone(keys, observed, signed_key_tags, now)`
  は **検証済み**の apex DNSKEY RRset を受けて遷移 (REVOKE は §2.1 どおり当該鍵の自己署名を
  要求)。hold-down 30 日 (add/remove、テストは注入)。`bootstrap` は DNSKEY 形式 anchor を
  Valid で seed。`active_dnskeys`/`to_anchors` が Valid+Missing を Chain 用 anchor に。
  JSON 永続化 (`load`/`save`、`managed_keys_path`、public_key は base64)。失敗時は driver が
  update を呼ばず active anchor 継続 + 警告 (純粋層は遷移のみ)。pure・rbs・steep green。
  AddPend→hold-down→Valid、KeyRem→Missing→KeyPres、RevBit→Revoked(anchor 除外)、自己署名
  なし REVOKE 無効、RemTime→Removed purge、永続化往復を検証 (green)。
  **driver 接続 (root DNSKEY 定期取得→update→保存) は engine 配線 (項目10) で実施。**
- 2026-06-16: チェックリスト 8 完了。`Pure::DNSSEC::AggressiveCache`
  (`pure/dnssec/aggressive_cache.rb`) を実装 (RFC 8198)。RRSIG 検証済みの NSEC/NSEC3 を
  signer ゾーンごとに expiry 付きで保持し、cache miss 時に `synthesize(qname, qtype,
  qclass, now)` が `Denial` 規則で NXDOMAIN/NODATA をローカル合成 (上流非問い合わせ)、
  証明不足/insecure は nil で上流フォールバック。**opt-out covering の NSEC3 は NXDOMAIN
  合成不可** (§5.2) のため `Denial.verify_nsec3_denial(..., aggressive: true)` を追加。
  TTL は §5.4 で 10800s 上限想定 (expires_at は driver が SOA.MINIMUM で算出)。LRU 上限
  (容量超過で最古を evict)・`evict_expired`。完全一致の `Pure::Cache` を補完する範囲
  index store (engine が miss 時に参照)。NXDOMAIN/NODATA 合成・範囲外 miss・期限切れ・
  非 IN・容量 evict・opt-out 拒否を検証 (green)。pure・rbs・steep green。
  **engine の miss-path 参照と挿入は項目10 で配線。**
- 2026-06-16: チェックリスト 6 完了。DO/CD/AD の bit plumbing。`Pure::Iterative::State` に
  `dnssec` フラグ追加 (既定 false で既存パス不変)、`initial(dnssec:)` で設定、sidequery
  子へ継承。`build_query_packet(dnssec:)` が DO=1 + EDNS (bufsize 1232) を上流クエリに付与。
  `response_skeleton` を `ad:`/`edns_options:` 受けに拡張し CD は **クエリの CD を echo**
  (RFC 標準)。`Pure::DNSSEC::Response` (`pure/dnssec/response.rb`) に純粋判定:
  `cd_passthrough?` (CD=1 で検証スキップ素通し)、`fail_closed?` (bogus は全員 SERVFAIL)、
  `ad_bit?`/`ad_value` (secure かつ クライアント DO=1 or AD=1 のみ AD) — ADR-040。
  非 DNSSEC は DO 無し・DNSSEC は DO=1、AD 既定/設定・CD echo・EDE options 添付、
  fail_closed/ad_bit/cd_passthrough を検証 (green)。フルテスト・rbs・steep green。
  **実際の Chain 起動と bit 適用 (検証結果→AD/SERVFAIL/EDE) は engine 配線 (項目10) で接続。**
- 2026-06-16: チェックリスト 10 完了。3 経路に DNSSEC 2nd-pass を配線。
  共有頭脳 `Shared::DnssecValidation` (`shared/dnssec_validation.rb`): 解決応答 + `resolve_message`
  /`verify` callable から answer/denial RRset を抽出→`Chain` を駆動→`dnssec_state` と
  応答 bit (AD/SERVFAIL/EDE, ADR-040) を算出。`apply` で client message 生成。署名済み
  root→example 階層に対し secure+AD / no-DO no-AD / bogus+SERVFAIL+EDE / unsigned→insecure /
  CD passthrough / NXDOMAIN を単体検証 (green)。各エンジン: **SyncDriver** (`trust_anchors`
  で DO=1 + 2nd-pass、DS/DNSKEY は内部 DO=1 再帰解決、crypto は同期 `validate_rrset`、
  RRSIG 検証は wall-clock)、**FiberEngine** (同形、fiber 内同期、`meta[:dnssec_state]` 設定)、
  **RactorEngine** (`ValidatorPool` を skeleton→実検証化し crypto を時間隔離 Ractor へ
  `[:validate_rrset]`→`[:secure]`/`[:bogus]`、iterator が trust_anchors/validators を spawn
  経由で受け 2nd-pass を駆動)。Validator Pool の secure/bogus を Ractor 内で単体検証 (green)。
  DNSSEC は `dnssec.trust_anchor` 未設定なら全経路 off で既存不変。全テスト・rbs・steep green。
  **3 経路の AD/SERVFAIL/insecure 一致 (end-to-end) は Knot fixture の conformance (項目12) で検証。**
- 2026-06-16: チェックリスト 12。**CI で走る分は green**:
  - vectors: `test/pure/dnssec/*` (validator 全 algo・bogus・期限/未発効、denial NSEC/NSEC3
    closest encloser/wildcard/opt-out + RFC 5155 ハッシュベクトル、chain、canonical_rdata
    golden、ede、managed_keys、aggressive_cache) + `test/pure/wire/test_dnssec_rr.rb`。
  - **KeyTrap fuzz** `test/fuzz/test_fuzz_dnssec.rb`: 3 カウンタの打ち切り (key_try /
    sig_verify 予算 / nsec3 iterations) → bogus、Chain の verify 上限、ランダム細工で
    validate_rrset / verify_nsec3_denial が例外を出さないこと (完了基準4、green)。
  - Validator Pool: `test/engines/ractor/test_validator_pool.rb` (Ractor 内 secure/bogus)。
  - 共有 2nd-pass: `test/shared/test_dnssec_validation.rb` (secure/bogus/insecure/NXDOMAIN)。
  - **conformance (live, skip-gated)** `test/engines/conformance/test_dnssec.rb`: Knot を
    `dnssec-signing: on` 化し (`knot.conf` の `signed` テンプレート)、`unsigned.` を DS なし
    委任で追加。fixture 到達 + `trust-anchor.key` (root KSK エクスポート) がある時のみ
    SyncDriver で signed→AD / unsigned→insecure / 署名 NXDOMAIN→AD を検証 (なければ skip、
    既存 `test_knot` と同方針)。Fiber/Ractor は同一 `Shared::DnssecValidation`/`Chain` 経路
    のため構造的に一致。README に DNSSEC 手順を追記、生成 anchor は .gitignore。
  - **未了 (後続)**: aggressive NSEC の engine miss-path 接続 (現状は store を単体検証のみ。
    「2 回目クエリで上流非問い合わせ」の E2E は consult/insert 配線が必要)、および実 Knot
    fixture での conformance 実走 (本環境では docker/Knot 不可のため skip)。
- 2026-06-16: チェックリスト 13 完了。`docs/dnssec.md` を新規作成 (フル運用ガイド:
  仕組み・dnssec_state 表・trust anchor 初期取得 (`unbound-anchor`)・config
  (`trust_anchor`/`managed_keys_path`)・RFC 5011 挙動・サポート algo (Ed448 注意)・
  否認/aggressive NSEC・KeyTrap 3 カウンタ・bogus/SERVFAIL & EDE トラブルシュート・
  AD が立たない時・CD/無効化・live smoke)。design doc に **ADR-033〜040** を追記
  (Chain top-down / Validator 粒度 + KeyTrap / algo + Ed448 / trust anchor + RFC 5011 /
  canonical_rdata / aggressive NSEC / EDE / CD・AD・DO)。§4.4・§9.3.6 に Phase 4 確定の
  反映ノート、§17 Current Status に Phase 4 完了行 + 残課題 (aggressive NSEC engine 接続・
  実 fixture conformance) を追記。
- 2026-06-16: チェックリスト 14 完了。`bundle exec rake`
  (clobber/compile/test/standard/steep) green: **357 runs / 1448 assertions /
  0 failures / 0 errors / 4 skips** (skip は Knot fixture 不在の DNSSEC conformance 3 +
  既存 1)、standardrb クリーン、steep "No type error detected"。
  **Phase 4 実装完了。** 後続: (a) aggressive NSEC の engine miss-path consult/insert 配線、
  (b) 実 Knot DNSSEC fixture / 実ドメインでの 3-way conformance 実走 (skip-gated 済み)、
  (c) デプロイ後の手動 live 確認 (完了基準 1/2)。
- 2026-06-16: 後続 (a) **aggressive NSEC の engine miss-path 配線完了**。
  `AggressiveCache` に SOA 保持 (`negative_soa`) を追加、`Shared::DnssecValidation` に
  `synthesize_negative` (検証済み範囲→AD 付き NXDOMAIN/NODATA 合成) と `aggressive_insert`
  (secure 否認の NSEC/NSEC3+SOA を TTL cap で挿入) を追加。**3 経路**に consult/insert を
  配線: SyncDriver / FiberEngine (engine が `aggressive_cache` 保持) / RactorEngine
  (worker-local、wl_cache と同方針)。cache miss 前に consult し、範囲内なら上流非問い合わせ
  でローカル合成、範囲外は上流フォールバック。real cache hit が優先。E2E
  (`test/reference/test_aggressive_nsec_e2e.rb`): 到達不可 upstream を与え、範囲内→即
  NXDOMAIN+AD (上流未問い合わせ)、範囲外→SERVFAIL (上流フォールバック) を検証 (green)。
  conformance に live ケース追加 (skip-gated)。残る後続は (b) 実 fixture conformance 実走、
  (c) 手動 live のみ。全テスト・rbs・steep green。
- 2026-11-02: **チェックリスト 7 の engine 接続が抜けていたと判明**。2026-06-16 の項目 7 は
  「driver 接続は engine 配線 (項目10) で実施」としていたが、項目 10 で配線したのは検証パス
  だけで、`ManagedKeys` を呼ぶエンジンは無く、`managed_keys_path` も読み書きされていない。
  anchor は起動時に 1 度読むだけ。2026-10-11 の root KSK ロールオーバー (KSK-2024、
  key tag 38696) のあとの設計レビューで判明した。KSK-2017 だけの anchor で署名付きゾーンが
  全件 SERVFAIL (EDE 9) になることを手元で再現した。本番は `dns-root-data` の
  `/usr/share/dns/root.key` が KSK-2024 を含んでいて影響なし。RFC 5011 の項目を未完了に
  戻し、`docs/dnssec.md` を実態 (anchor 更新 + 再起動で追従) に合わせて書き換えた。

### 確定した設計 (バッチ別サマリ)

#### batch 1

- 検証フロー = **解決後の top-down 検証パス** (`Pure::DNSSEC::Chain` が root→当該ゾーン
  を辿り、DNSKEY/DS は Iterator が effect 取得、crypto は Validator)。
- canonical RDATA = **codec の `canonical_rdata(rr)` 再シリアライザ** (パース済み RR から)。
- スコープ = **フル DNSSEC**: 正引き連鎖 + NSEC/NSEC3 否認 + aggressive NSEC (RFC 8198)
  + RFC 5011 自動更新 + EDE (RFC 8914) をすべて本 Phase に含める。
- KeyTrap 3 カウンタは Limits v0 に既存、消費するだけ (値見直しは別途)。

#### batch 2

- 検証 orchestration = 独立した `Pure::DNSSEC::Chain` 状態機械、各ドライバが 2nd パスで回す。
- Validator 粒度 = 1 RRset × DNSKEY 集合 (`dnssec_max_key_try` はこの単位)。
- trust anchor = `dnssec.trust_anchor` ファイルパス、設定時のみ DNSSEC 有効。

#### batch 3

- Chain fetch = 高レベル `[:fetch_rrset, qname, qtype]` (ドライバが再帰 resolve、検証内
  fetch は入れ子検証なし)、crypto は `[:verify, …]` で Validator。
- DNSSEC 有効時は全上流クエリで DO=1。
- CD/AD = RFC 標準 (DO 無関に検証・bogus は全員 SERVFAIL・AD は secure & DO/AD のみ・
  CD=1 で検証スキップ素通し)。

#### batch 4

- 否認証明はフル (closest encloser + wildcard + opt-out)、NSEC3 反復は上限超で bogus。
- aggressive NSEC は既存 negative cache (LRU) を拡張して検証済み範囲を保持。
- Validator プロトコル = `[:validate_rrset, canonical_bytes, rrsig, dnskey_set, req]`
  → `[:secure]`/`[:bogus, reason]`、カウントは Validator 内、Fiber/Sync 同期直呼び。

#### batch 5

- RFC 5011 = ブートストラップ `dnssec.trust_anchor` + read-write `dnssec.managed_keys_path`、
  hold-down 30 日、失敗時は直近成功継続 + 警告。
- EDE = DNSSEC 理由コードのみ (6 + 7/8/9/10)、`Edns.options` にエンコード。
- Ed448 #16 を含めるが OpenSSL 未対応なら insecure フォールバック + docs 明記。

#### batch 6

- conformance = Knot 署名 stub + pure vectors の 3-way (実ドメインは手動 live smoke)。
- KeyTrap 値は現状維持 (150/32/4、Limits 変更なし)。
- `docs/dnssec.md` はフル運用ガイド。

### 起案時に確認した既存の足場

- `Pure::Wire::DnssecRR` モジュールは存在 (現状 DNSSEC RR を `RR::Unknown` で受け)。
- `State.pending_validation` / `apply_dnssec_result` / `:need_dnssec` のプレースホルダ
  あり (未 emit)。
- `ValidatorPool` skeleton Ractor あり (`[:validate, ...]` → `[:indeterminate]` を返す
  だけ)。Engine 配線は「Phase 4 で一括」と skeleton コメントに明記。
- `Entry.dnssec_state` / `rrsig` 列あり。telemetry schema §4.3 に `dnssec_state` enum
  あり (スキーマ変更不要)。
- Config に `dnssec:` Hash トップレベルあり (本 Phase で `trust_anchor` /
  `managed_keys_path` を定義)。
- KeyTrap **3 カウンタは Limits v0 に揃っている** (`dnssec_max_sig_verify`=32 /
  `dnssec_max_key_try`=4 / `nsec3_max_iterations`=150)。Phase 4 はこれを消費するだけ。
- `Wire::TYPE` に DNSKEY(48)/RRSIG(46)/NSEC(47)/NSEC3(50)/DS(43) 定数あり。codec は
  これらを現状 `RR::Unknown(type, rdata)` で受ける (raw rdata 保持)。
- `Edns` に `do_flag` / `options` あり (EDE は options に載る)。`Header` に `ad`/`cd` あり。
- Knot fixture (`test/support/knot/`) は `# dnssec-signing: on # Phase 4 で有効化` と
  なっており、署名ゾーン conformance の足場が用意済み。
