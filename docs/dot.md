# DNS-over-TLS (DoT, RFC 7858)

Phase 5 で追加された双方向 DoT の運用ガイド。設定スキーマの詳細は
`lib/carbuncle/resolver/shared/config.rb`、内部設計は `dns-resolver-design.md`
の ADR-044〜048 を参照。

carbuncle の DoT は 2 方向ある:

1. **上り（フォワーディング）**: carbuncle が未キャッシュ・未ブロックのクエリを
   設定済みの DoT 上流リゾルバへ TLS で転送する。反復解決の代わりに使う
   opt-in モード。
2. **下り（DoT リスナ）**: スタブクライアントから 853/TLS でクエリを受け付ける。

両方は独立に有効化でき、両エンジン（Ractor / Fiber）で動く。

## 上り: フォワーディングモード

```yaml
upstream:
  mode: forwarding              # iterative(既定) | forwarding
  forwarders:
    - address: 1.1.1.1          # 必須・IP リテラルのみ（ホスト名不可）
      port: 853                 # 既定 853
      auth_name: cloudflare-dns.com
      profile: strict           # strict(既定) | opportunistic
      spki_pins: []             # 任意・base64(SHA-256 of SubjectPublicKeyInfo)
    - address: 9.9.9.9
      auth_name: dns.quad9.net
      profile: strict
      ca_file: /etc/ssl/quad9.pem  # 任意・この forwarder の CA バンドル
```

- `mode: forwarding` なら `forwarders` は非空必須。空 or 全上流が障害 →
  クライアントには **SERVFAIL**（平文へのフォールバックはしない）。
- forwarders は **設定順にステートレスに試行**（死活記憶なし）。接続/TLS/timeout
  障害のときだけ次へフォールオーバー。上流が返した SERVFAIL/REFUSED/NXDOMAIN は
  有効応答としてそのまま返す。
- フォワーディング中も DNSSEC ローカル検証は継続する（後述）。
- 反復解決用の root hints はフォワーディングモードでは無視される。

### 認証プロファイル（RFC 7858 §4.2）

| 指定 | 検証内容 |
|------|----------|
| `strict` + `auth_name` のみ | PKIX チェーン（システム CA か `ca_file`）+ ホスト名一致 |
| `strict` + `spki_pins` のみ | SPKI pin 一致のみ（self-signed 上流可、PKIX 不要） |
| `strict` + 両方 | 上記 **両方**（AND） |
| `opportunistic` | 暗号化のみ・検証なし |

**Strict が既定**。`strict` の forwarder には `auth_name` か `spki_pins` の
いずれかが必須。TLS は最低 1.2（1.3 優先）。

### SPKI pin の取得

`spki_pins` は上流証明書の SubjectPublicKeyInfo の SHA-256 を base64 した値:

```sh
echo | openssl s_client -connect 1.1.1.1:853 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

### DNSSEC との関係

`dnssec.trust_anchor` を設定している（検証 ON）場合、フォワーディングは:

- 上流へ `DO=1, CD=1` で問い合わせ（上流の検証を抑止し RRSIG を受領）、
  carbuncle 側で Phase 4 validator により**ローカル検証**する。
- 検証失敗（bogus）→ SERVFAIL（fail-closed）。DS/DNSKEY サブ解決も上流へ転送。

検証 OFF（trust anchor 未設定）の場合は client の DO/CD を passthrough し、
上流（検証済みリゾルバ）に検証を委ねる。carbuncle 側では AD をクリアする。

## 下り: DoT リスナ

```yaml
listen:
  udp: ["0.0.0.0:53"]
  tcp: ["0.0.0.0:53"]
  dot: ["0.0.0.0:853"]          # 追加
  tls:                          # 全 dot リスナ共通の単一ブロック
    cert_path: /etc/carbuncle/dot.crt
    key_path: /etc/carbuncle/dot.key
```

- `listen.dot` が 1 つでもあれば `listen.tls.cert_path`/`key_path` は必須。
- 証明書は**起動時に一度ロード**する。Let's Encrypt 等で更新したらサービスを
  再起動して反映する（hot-reload は将来課題）。
- ALPN `"dot"` を広告するが必須にしない。クライアント証明書（mTLS）は非対応。
- per-client レートリミットはハンドシェイク後に適用される。

cert/key の権限と 853 番ポートの開放については `docs/operations.md` を参照。

## チューニング（limits）

すべて `limits:` ブロックで上書き可（既定値）:

| キー | 既定 | 用途 |
|------|------|------|
| `dot_handshake_timeout_ms` | 3000 | 上流 TLS ハンドシェイクの上限 |
| `dot_idle_timeout_ms` | 15000 | プール接続の idle 失効（Fiber） |
| `dot_max_conns_per_upstream` | 2 | (address,port) 毎のプール上限（Fiber） |
| `dot_listener_handshake_timeout_ms` | 3000 | inbound ハンドシェイク deadline |
| `dot_max_concurrent_handshakes` | 64 | listener 毎の同時進行ハンドシェイク |
| `dot_max_connections` | 512 | listener 毎の確立済み DoT 接続上限 |

## 動作確認

```sh
# 上り（フォワーディング）
dig @127.0.0.1 example.com           # 応答が返る
dig @127.0.0.1 +dnssec internetsociety.org   # 署名ゾーンは AD

# 下り（DoT リスナ）
kdig +tls @127.0.0.1 example.com     # または dig +tls
```

## トラブルシュート

- **全クエリ SERVFAIL**: 上流到達性・`auth_name`/`spki_pins`/`ca_file` の検証失敗を疑う。
  `logging.level: debug` で `iterator.forward_query` イベントを確認。
- **DoT リスナに繋がらない**: cert/key のパス・権限、853 番の listen/開放を確認。
- **証明書更新が反映されない**: サービス再起動が必要（起動時ロードのため）。
