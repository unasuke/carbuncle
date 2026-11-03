# DNSSEC 検証 (Phase 4)

carbuncle は DNSSEC 検証リゾルバとして動作できる。`dnssec.trust_anchor` を
設定したときのみ検証が有効になり、未設定なら従来どおり検証なしで解決する
(ADR-036)。検証は純粋層 `Pure::DNSSEC` で行い、RactorEngine では Validator
Pool Ractor に隔離、FiberEngine / SyncDriver は同期で駆動する。

## 仕組み (概要)

通常の iterative 解決で答えを得たあと、**解決後の 2nd パス**として
`Pure::DNSSEC::Chain` が trust anchor (root) から当該ゾーンまで top-down に
信頼の連鎖を組み立てて検証する (ADR-033):

1. 各ゾーン境界で **DS** を取得し、親ゾーンの鍵で DS RRset を検証する。
2. DS に一致する **DNSKEY** を取得し、apex DNSKEY RRset の自己署名を検証して
   そのゾーンの鍵を確立する。
3. 当該ゾーンの鍵で **答え RRset** (または NSEC/NSEC3 の否認証明) を検証する。

DS が認証付きで「存在しない」と示され、その名前がゾーンカット (NSEC/NSEC3 に NS が
あり SOA が無い) なら、そのゾーン以下は **insecure** (未署名) として扱う。NS の無い名前
(空の非終端やホスト) はカットではないので、鍵を変えずに次のラベルへ進む (ADR-067)。

**RRSIG の無い応答も、それだけでは insecure にしない** (ADR-067)。root から答えの名前まで
1 ラベルずつ DS をたどり、途中で未署名の委任が証明されたときだけ insecure。署名付きの鍵が
答えの名前まで続いていたら、署名が剥がされたとみなして bogus (EDE 10)。DS / DNSKEY の
取得結果はキャッシュされるので、2 回目以降の問い合わせは増えない。

> **TCP フォールバック必須**: DNSKEY/RRSIG RRset は UDP の EDNS バッファ (1232B) を
> しばしば超え、権威は TC=1 で切り詰める。上流応答が TC=1 のときは同一クエリを TCP で
> 再送して完全な応答を取得する (RFC 7766、ADR-042)。これが無いと検証材料 (署名) が
> 揃わず全件 `insecure` に倒れる。発火回数は control-plane `stats` の
> `queries_tcp_fallback` で確認できる。

> **RRSIG/NSEC のクライアント可視性は DO ビットだけで制御**: resolver は内部で RRSIG /
> NSEC / NSEC3 を保持し、2nd パス検証と cache 再構築に使う。クライアントへの応答で
> DNSSEC 補助レコードを返すのは `DO=1` のときのみ (RFC 4035 §3.2.1)。**クエリの
> `AD=1` は可視性の要求ではない** — RFC 6840 §5.7 は AD=1 を「DO で DNSSEC データを
> 要求することなく AD ビットを理解していると示す signal」と定義しており、レコードの
> 同梱は求めない。`dig` / `kdig` は既定で `AD=1 DO=0` を送るため、これが最も普通の
> スタブの形になる。2 つの条件を混同しないこと:
>
> | 条件 | 判定 |
> |------|------|
> | 応答に RRSIG/NSEC/NSEC3 等を含める | `DO=1` のみ |
> | 応答の `ad` ビットを立てる | `secure` かつ (`DO=1` または `AD=1`) — RFC 6840 §5.8 |
>
> したがって `AD=1 DO=0` のクエリには「通常の RR + `ad` ビットあり・補助レコードなし」が
> 返る。CD=1 は検証を切るだけで可視性は同じ DO 規則 (CD=1+DO=1 で RRSIG 通過、
> CD=1+DO=0 で strip)。キャッシュは判定結果を持つので、ヒットでも初回ミスと同じ AD が
> 立つ (ADR-069)。

検証結果 (`dnssec_state`):

| state | 意味 | 応答 |
|-------|------|------|
| `secure` | 信頼の連鎖が成立し署名が有効 | **AD ビット**を立てる (クライアントが DO=1 か AD=1 のとき) |
| `insecure` | 未署名ゾーン (DS 不在を認証) | 通常応答・AD なし |
| `bogus` | 検証失敗 (改竄 / 期限切れ / 鍵不一致 / 署名の剥がされた応答 等) | **SERVFAIL** (fail closed、全クライアント) + EDE |
| `indeterminate` | クライアントが CD=1 で検証スキップを要求 | 素通し・AD なし |
| `indeterminate` | 1 クエリの期限 (`total_resolve_timeout_ms`) までに検証が終わらなかった | **SERVFAIL** (EDE なし) |

`bogus` は誰に対しても SERVFAIL を返す (非 DO クライアントも保護)。

### キャッシュ (ADR-069)

- 答えは**検証の後に**、判定結果 (`secure` / `insecure`) 付きで回答キャッシュに書く。
  ヒットしたらその判定をそのまま使い、検証し直さない。TTL は RRSIG の Original TTL と
  有効期限までの残りで頭打ちにする。
- `bogus` と時間切れは書かない。FiberEngine は `bogus` の質問を 60 秒覚えておき (bad
  cache)、その間は上流に行かずに同じ SERVFAIL + EDE を返す。`flush_cache` と anchor の
  再読込で消える。
- DS / DNSKEY の取得結果と CD=1 の答えは検証前の `indeterminate` で書き、CD=0 のクエリが
  ヒットしたときに検証して判定を書き戻す。
- 紹介応答のグルーと NS のアドレスは「グルー」としてキャッシュし、NS のアドレスを引く
  ときにしか使わない。クライアントの問い合わせへの答えにはせず、権威応答のエントリを
  上書きもしない (ADR-070)。

## 初期セットアップ

### 1. trust anchor の取得

IANA root trust anchor は **同梱しない** (§4.4)。OS のパッケージか
`unbound-anchor` で用意する。

Debian / Ubuntu では `dns-root-data` パッケージが DNSKEY 形式の
`/usr/share/dns/root.key` を提供する。本番 (vanadium) はこれを使っている:

```sh
apt install dns-root-data
```

パッケージを使わない場合は `unbound-anchor` で生成する:

```sh
unbound-anchor -a /var/lib/carbuncle/root.key
```

anchor ファイルは DNS presentation 形式の DNSKEY もしくは DS レコードであればよい
(`;` コメント・`( )` 継続に対応)。DS 形式で手書きする場合は、IANA の
[root-anchors.xml](https://data.iana.org/root-anchors/root-anchors.xml) に載っている
現行の root KSK をすべて書く。2026-11 時点では次の 2 行になる:

```
. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D ; KSK-2017
. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16 ; KSK-2024
```

> **KSK-2024 (key tag 38696) が必須**: 2026-10-11 の root KSK ロールオーバー以降、
> root の DNSKEY RRset に署名しているのは KSK-2024 だけになった。KSK-2017 (20326)
> しか持たない anchor では root の鍵を確立できず、**署名付きゾーンがすべて SERVFAIL
> (EDE 9)** になる。未署名ゾーンは引けるので気づきにくい。確認方法は
> 「トラブルシュート」を参照。KSK-2017 の行は残しておいてよい (revoke 後は何にも
> 一致しなくなるだけ)。

### 2. 設定

YAML 設定の `dnssec:` ブロック:

```yaml
dnssec:
  trust_anchor: /usr/share/dns/root.key   # 必須: これで検証 ON (dns-root-data の場合)
```

- `dnssec.trust_anchor`: anchor のファイルパス (read-only)。
  **設定した時点で DNSSEC 検証が有効化される**。起動時と SIGHUP のときだけ読むので、
  ファイルを更新したら `systemctl reload carbuncle-resolver` する (FiberEngine。
  RactorEngine は再起動)。
- `dnssec.managed_keys_path`: RFC 5011 の管理状態を置く予定の read-write ファイル。
  設定としては受け付けるが、**現状はどのエンジンも読み書きしない** (次節)。未指定なら
  trust anchor と同じディレクトリの `carbuncle-managed-keys.json`。

ファイルパーミッション: trust anchor は改竄されると検証が意味を失うので、書き込みは
root (パッケージ管理) かリゾルバ専用 UID に限る (§9.3.6)。

## root KSK のロールオーバー (RFC 5011 は未接続)

**carbuncle は root KSK のロールオーバーに自動では追従しない。** RFC 5011 の状態機械
(`Pure::DNSSEC::ManagedKeys`: add-pending / hold-down 30 日 / Valid / Missing /
Revoked) は純粋層にあるが、どのエンジンからも呼ばれておらず、`managed_keys_path` も
読み書きされない (ADR-036 の 2026-11-02 訂正、ADR-066)。trust anchor は起動時と
SIGHUP のときに `dnssec.trust_anchor` を読むだけ。

運用で追従する:

- `dns-root-data` の場合: パッケージ更新で `/usr/share/dns/root.key` に新しい KSK が
  入る。**更新後に `systemctl reload carbuncle-resolver`** で anchor を読み直す (unit の
  `ExecReload` が SIGHUP を送る)。RactorEngine は再読込に対応していないので再起動する。
- `unbound-anchor` の場合: 定期的に再実行してファイルを更新し、変わったら reload する。
- ロールオーバーの予定は IANA が告知する (<https://www.iana.org/dnssec>)。

### anchor の健全性チェック (FiberEngine)

FiberEngine は起動直後と 1 時間ごと、および SIGHUP で読み直した直後に、`. DNSKEY` を
解決して anchor で検証できるかを確かめる (ADR-066)。結果は 3 通り:

| 状態 | 意味 | ログ |
|------|------|------|
| `ok` | root の DNSKEY RRset を anchor で検証できた | 起動後最初と、`ok` に戻ったときだけ `dnssec.anchor_ok` (info) |
| `unhealthy` | RRset は取れたが検証できない (anchor が古い) | 毎回 `dnssec.anchor_unhealthy` (error)。payload の `signing_key_tags` と `anchor_key_tags` を見比べる |
| `unknown` | root の DNSKEY RRset を取れなかった (上流に届かない等) | 毎回 `dnssec.anchor_check_failed` (warn) |

状態は制御面 `stats` の `dnssec_anchor_status` と `dnssec_anchor_checked_at` (epoch ms) でも
見られる。不健全でも起動は止めない。

SIGHUP で読み直すのは trust anchor だけ。パースに失敗したら古い anchor のまま
`dnssec.anchor_reload_failed` (error) を出し、成功したら `dnssec.anchor_reloaded` (info) を
出してすぐ健全性チェックを走らせる。

## サポートするアルゴリズム

RFC 8624 の MUST / RECOMMENDED に限定する (ADR-035):

| algo | 種別 | 扱い |
|------|------|------|
| 8 | RSA/SHA-256 | 検証する |
| 10 | RSA/SHA-512 | 検証する |
| 13 | ECDSA P-256/SHA-256 | 検証する |
| 14 | ECDSA P-384/SHA-384 | 検証する |
| 15 | Ed25519 | 検証する |
| 16 | Ed448 | 検証する (下記注意) |
| 上記以外 (例 5/7 = RSA/SHA-1) | — | **insecure 扱い** (未署名とみなす) |

DS digest type は **2 (SHA-256) / 4 (SHA-384)** のみ。それ以外しか提供しない
ゾーンは insecure。判定は DS の単位で行い、使える DS が 1 つでもあればそれで連鎖を組む
(RFC 4035 §5.2 / RFC 6840 §5.2)。

**RSA の鍵長**: 法が `dnssec_max_rsa_bits` (既定 4096) を超える RSA の DNSKEY は未対応の
鍵として扱う。DS がそうした鍵しか指していなければ、そのゾーンは insecure。巨大な鍵で
1 回の検証を重くする攻撃を防ぐため (FiberEngine は検証をリアクタ上で行う)。開発機
(Ryzen 7 3700X) では、上限ぎりぎりの RSA-4096 (公開指数 64 bit) でも 1 回の検証は p99 0.66 ms
(`test/perf/dnssec_verify_bench.rb`)。

**Ed448 (#16) の注意**: 実行時に OpenSSL が Ed448 に対応しているかを
`Pure::DNSSEC.algorithm_supported?(16)` で判定する。**未対応のビルドでは
Ed448 を insecure フォールバック** (検証せず未署名とみなす) する。算法
downgrade を許すリスクは設計判断として受容している (ADR-035)。

## 否認応答の検証

NSEC / NSEC3 双方の完全な否認証明に対応する (RFC 4035 §5.4 / RFC 5155 §8):
NXDOMAIN の closest encloser 証明、wildcard 存在/不在証明、NSEC3 opt-out に
よる未署名委任の insecure 判定。NSEC3 反復回数が上限 (`nsec3_max_iterations`)
を超えると bogus で打ち切る。

偽造や壊れた応答に対する扱い (Phase 6 spec B-1):

- **RRSIG の signer** がオーナー名と同じか祖先でない RRSIG (他のゾーンの鍵で署名された
  もの) は捨てる。正しい RRSIG が残ればそれで検証し、1 枚も残らなければ bogus。
- **RRSIG が複数**あれば、鍵に合うものを `dnssec_max_sig_verify` の範囲で順に試す。
  1 枚でも検証できれば secure (期限切れの 1 枚で打ち切らない)。
- **ワイルドカードで展開された正答** (RRSIG の Labels がオーナー名より少ない) は、
  authority の NSEC/NSEC3 で「より近い名前が存在しない」ことを確かめられたときだけ
  secure。証明が無ければ bogus。
- **NSEC3 opt-out** で NXDOMAIN を示す応答は、名前の不在の証明にならない
  (RFC 5155 §9.2) ので insecure (AD なし、SERVFAIL にもしない)。
- **委任点の NSEC** (NS あり・SOA なし) は親ゾーンの記録なので、その配下の名前の
  否認にも、DS 以外の型の NODATA にも使わない (RFC 6840 §4.1)。aggressive NSEC も同じ。
- **ワイルドカード名そのものの NSEC/NSEC3** はワイルドカードが存在する証拠なので、
  NXDOMAIN の証明に使わない。

### CNAME 鎖 (ADR-068)

CNAME をたどった応答は、各ホップの CNAME RRset と最終の RRset (CNAME の後に
NXDOMAIN / NODATA なら最後の名前についての否認) を、それぞれ検証する。全体の結果は
最も悪いもの (bogus > indeterminate > insecure > secure) で、すべて secure のときだけ
AD が立つ。署名付きゾーンから未署名ゾーンへの CNAME は insecure になる。
`dnssec_max_sig_verify` は鎖全体で共有する。ただし、同じ解決の中で一度行った検証 (root の
DNSKEY、同じ TLD の DS や DNSKEY、同じ未署名の委任の DS 不在の証明など) は結果を使い回し、
数え直さない。数えるのは異なる検証の回数で、ホップの数ではない。

### aggressive NSEC (RFC 8198)

検証済みの NSEC/NSEC3 範囲をキャッシュに保持し、その範囲に収まる後続クエリは
**上流に問い合わせず**ローカルで NXDOMAIN/NODATA を合成する。opt-out の
covering NSEC3 では合成しない (§5.2)。

## KeyTrap (CVE-2023-50387) 対策

検証コストに 3 種の hard limit を設け、いずれかを超えると bogus で打ち切る
(§9.3.6、Limits v0):

| カウンタ | 既定値 | 範囲 |
|----------|--------|------|
| `dnssec_max_sig_verify` | 32 | 1 解決全体の RRSIG 検証回数 (同じ検証の使い回しは数えない) |
| `dnssec_max_key_try` | 4 | 1 RRset の検証で試す DNSKEY 数 |
| `nsec3_max_iterations` | 150 | NSEC3 ハッシュ反復回数 |

RactorEngine では検証が Validator Pool Ractor 上で動くため、重い検証があっても
Listener はブロックされない。ただし Ractor は外から kill できず、Supervisor も
起動されていない (ADR-021 の訂正) ので、止まった Validator を回収する仕組みは無い。
FiberEngine は検証をリアクタ上で同期的に行う。

## トラブルシュート

### SERVFAIL が返る (bogus)

DNSSEC 検証に失敗している。応答の EDNS に **Extended DNS Error (EDE,
RFC 8914)** が付くので INFO-CODE を確認する (ADR-039):

| EDE | 意味 | 主な原因 |
|-----|------|----------|
| 6 | DNSSEC Bogus | 署名不一致・連鎖断・その他 |
| 7 | Signature Expired | RRSIG の有効期限切れ (権威側の再署名漏れ / 時刻ずれ) |
| 8 | Signature Not Yet Valid | RRSIG の inception が未来 (リゾルバの時計が遅れ) |
| 9 | DNSKEY Missing | DS に一致する DNSKEY が見つからない |
| 10 | RRSIGs Missing | 署名されているべき RRset に RRSIG がない |

`dig +dnssec <name>` でクライアントから EDE を確認できる:

```
dig @127.0.0.1 -p 5353 +dnssec dnssec-failed.org
;; ->>HEADER<<- ... status: SERVFAIL ...
; EDE: 6 (DNSSEC Bogus)
```

確認の指針:
- EDE 7/8 が出たら **リゾルバの時刻**を NTP で同期する (RRSIG は wall-clock で
  検証する)。
- 署名付きゾーンが**どれも** EDE 9 になるなら trust anchor が古い (下記)。
- EDE 9/10 が断続的に出るなら権威側の鍵ロール / 再署名のタイミング問題を疑う。
- 特定ゾーンだけ常に bogus なら、まず権威ゾーン自体の DNSSEC 健全性を
  外部ツール (例 DNSViz) で確認する。

### 署名付きゾーンがすべて SERVFAIL (EDE 9) になる

trust anchor に、いま root の DNSKEY RRset を署名している KSK が無い。root の鍵を
確立できないので、署名付きゾーンはすべて bogus になる (未署名ゾーンは引ける)。

```sh
# root の DNSKEY RRset を署名している KSK の key tag (7 列目。2026-11 時点は 38696)
dig +dnssec +short . DNSKEY | grep '^DNSKEY'

# anchor にその鍵があるか (DS 形式なら key tag、DNSKEY 形式なら公開鍵の先頭で探す)
grep -E '38696|AwEAAa96jeuk' /usr/share/dns/root.key
```

FiberEngine なら、ログの `dnssec.anchor_unhealthy` と `stats` の
`dnssec_anchor_status: "unhealthy"` で先に気づける。鍵が無ければ anchor を更新して
(`dns-root-data` を更新する、または上の DS 行を足す) `systemctl reload carbuncle-resolver`
する (RactorEngine は再起動)。

### AD ビットが立たない

- クライアントが **DO=1 または AD=1** を立てているか確認する (どちらも無い
  クエリには、検証が secure でも AD を立てない / RFC 6840 §5.7)。
- ゾーンが実際に署名されているか (未署名なら `insecure` で AD は付かない)。
- `dnssec.trust_anchor` が設定され、anchor が正しく読み込めているか。

### 検証を一時的に無効化したい

`dnssec.trust_anchor` を外す (検証ごと OFF) か、クライアント側で **CD=1**
(Checking Disabled) を立てると、そのクエリは検証をスキップして素通しする
(`dnssec_state=indeterminate`、AD なし)。

## 動作確認 (live smoke)

```sh
# 正しく署名されたゾーン → AD が立つ
dig @127.0.0.1 -p 5353 +dnssec internetsociety.org
#   ... flags: qr rd ra ad ; ...

# 意図的に bogus なゾーン → SERVFAIL
dig @127.0.0.1 -p 5353 +dnssec dnssec-failed.org
#   ... status: SERVFAIL ...
```

オフラインの 3 経路 conformance は Knot fixture を用いる
(`test/support/knot/README.md` の DNSSEC 節を参照)。
