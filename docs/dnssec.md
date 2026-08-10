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

DS が認証付きで「存在しない」と示されたら、そのゾーン以下は **insecure**
(未署名) として扱う。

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
> CD=1+DO=0 で strip)。検証は cache hit でも再実行される (CPU のみ、ネットワーク
> 不要) ので、初回ミスと同じ AD が必ず立つ (ADR-043)。

検証結果 (`dnssec_state`):

| state | 意味 | 応答 |
|-------|------|------|
| `secure` | 信頼の連鎖が成立し署名が有効 | **AD ビット**を立てる (クライアントが DO=1 か AD=1 のとき) |
| `insecure` | 未署名ゾーン (DS 不在を認証) | 通常応答・AD なし |
| `bogus` | 検証失敗 (改竄 / 期限切れ / 鍵不一致 等) | **SERVFAIL** (fail closed、全クライアント) + EDE |
| `indeterminate` | クライアントが CD=1 で検証スキップを要求 | 素通し・AD なし |

`bogus` は誰に対しても SERVFAIL を返す (非 DO クライアントも保護)。`secure`
だけがキャッシュに書かれ、`bogus`/`indeterminate` はキャッシュしない。

## 初期セットアップ

### 1. trust anchor の取得

IANA root trust anchor は **同梱しない** (§4.4)。`unbound-anchor` などで取得
して配置する:

```sh
# DNSKEY または DS 形式の presentation ファイルを生成
unbound-anchor -a /var/lib/carbuncle/root.key
```

`root.key` は DNS presentation 形式の DNSKEY もしくは DS レコードであればよい
(`;` コメント・`( )` 継続に対応)。例 (root KSK-2017 の DS 形式):

```
. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
```

### 2. 設定

YAML 設定の `dnssec:` ブロック:

```yaml
dnssec:
  trust_anchor: /var/lib/carbuncle/root.key        # 必須: これで検証 ON
  managed_keys_path: /var/lib/carbuncle/managed-keys.json  # 任意 (既定: anchor 隣)
```

- `dnssec.trust_anchor`: ブートストラップ anchor のファイルパス (read-only)。
  **設定した時点で DNSSEC 検証が有効化される**。
- `dnssec.managed_keys_path`: RFC 5011 自動更新の管理状態を書き込む read-write
  ファイル。未指定なら trust anchor と同じディレクトリの
  `carbuncle-managed-keys.json`。

ファイルパーミッション: trust anchor / managed-keys はリゾルバ専用 UID のみが
読み書きできるようにする (§9.3.6)。

## RFC 5011 自動更新

root KSK ロールオーバーに自動追従する (ADR-036)。`dnssec.trust_anchor` を
ブートストラップに、管理状態を `managed_keys_path` に永続化する
(再起動で hold-down 進捗を保持)。

- 新しい KSK を初めて見ると **add-pending** になり、**hold-down 30 日**経過後に
  trust anchor へ取り込む (Valid)。
- 既存鍵が REVOKE ビット付き (かつ当該鍵で自己署名) で現れたら **Revoked** に
  し、以後 trust anchor として永久に使わない。
- 更新の取得・検証に失敗したときは **直近成功時の anchor を継続使用**し、
  警告ログを出す。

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
ゾーンは insecure。

**Ed448 (#16) の注意**: 実行時に OpenSSL が Ed448 に対応しているかを
`Pure::DNSSEC.algorithm_supported?(16)` で判定する。**未対応のビルドでは
Ed448 を insecure フォールバック** (検証せず未署名とみなす) する。算法
downgrade を許すリスクは設計判断として受容している (ADR-035)。

## 否認応答の検証

NSEC / NSEC3 双方の完全な否認証明に対応する (RFC 4035 §5.4 / RFC 5155 §8):
NXDOMAIN の closest encloser 証明、wildcard 存在/不在証明、NSEC3 opt-out に
よる未署名委任の insecure 判定。NSEC3 反復回数が上限 (`nsec3_max_iterations`)
を超えると bogus で打ち切る。

### aggressive NSEC (RFC 8198)

検証済みの NSEC/NSEC3 範囲をキャッシュに保持し、その範囲に収まる後続クエリは
**上流に問い合わせず**ローカルで NXDOMAIN/NODATA を合成する。opt-out の
covering NSEC3 では合成しない (§5.2)。

## KeyTrap (CVE-2023-50387) 対策

検証コストに 3 種の hard limit を設け、いずれかを超えると bogus で打ち切る
(§9.3.6、Limits v0):

| カウンタ | 既定値 | 範囲 |
|----------|--------|------|
| `dnssec_max_sig_verify` | 32 | 1 解決全体の RRSIG 検証回数 |
| `dnssec_max_key_try` | 4 | 1 RRset の検証で試す DNSKEY 数 |
| `nsec3_max_iterations` | 150 | NSEC3 ハッシュ反復回数 |

RactorEngine では検証が Validator Pool Ractor 上で動くため、暴走しても
Listener / Iterator はブロックされず、Supervisor が暴走 Validator を kill
できる。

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
- EDE 9/10 が断続的に出るなら権威側の鍵ロール / 再署名のタイミング問題を疑う。
- 特定ゾーンだけ常に bogus なら、まず権威ゾーン自体の DNSSEC 健全性を
  外部ツール (例 DNSViz) で確認する。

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
