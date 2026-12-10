#!/usr/bin/env bash
# M3 4-Lineage Independent Cryptographic Oracle Docker Verification for CTQC.
#
# Mounts the repository read-only at /work so host build artifacts (target/)
# are never modified, builds three independent oracle harnesses inside /tmp
# in a reproducible Debian Trixie + Rust container, and executes LIVE
# bidirectional differential cross-checks across all 4 independent lineages:
#
#   Lineage 1 (CTQC):         libcrux/F* + owned FrodoKEM-1344-SHAKE + owned FastSlhSigningKey
#                             + x25519-dalek / x448 / ed25519-dalek
#   Lineage 2 (OpenSSL 3.5):  Independent C implementation (ML-KEM-768/1024, ML-DSA-65/87,
#                             SLH-DSA-SHAKE-256f/256s, X25519, X448, Ed25519,
#                             SHA3-256/512, SHAKE256, KMAC256)
#   Lineage 3 (Botan 3.x):    Independent C++ implementation (ISO/IEC 18033-2 Amd 2
#                             FrodoKEM-1344-SHAKE, ML-KEM-768/1024, ML-DSA-65/87,
#                             SLH-DSA-SHAKE-256f/256s, X25519, X448, Ed25519)
#   Lineage 4 (RustCrypto):   Independent upstream `slh-dsa` crate + offline
#                             `independent_vectors_suite` cross-check
#
# Fail-closed: any single byte mismatch or unexpected error exits non-zero.
#
# Environment overrides:
#   CTAI_ORACLE_IMAGE   Base Rust+Debian Trixie image (default: rust:1.100.1-slim-trixie)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BASE_IMAGE="${CTAI_ORACLE_IMAGE:-rust:1.100.1-slim-trixie}"

echo "[oracles-docker] Running 4-Lineage Independent Oracle Verification in ${BASE_IMAGE}..."

MSYS_NO_PATHCONV=1 docker run --rm -i \
    -v "${REPO_ROOT}:/work:ro" \
    -e "DEBIAN_FRONTEND=noninteractive" \
    "${BASE_IMAGE}" \
    bash -euo pipefail <<'CONTAINER_SCRIPT'
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends \
            botan \
            g++ \
            gcc \
            libbotan-3-dev \
            libc6-dev \
            libssl-dev \
            openssl \
            python3 >/dev/null

        echo "=== [oracles-docker] Live Toolchain & Independent Oracle Versions ==="
        echo "Rust:    $(rustc --version)"
        echo "OpenSSL: $(openssl version)"
        echo "Botan:   $(botan version)"

        WORK_TMP="/tmp/ctai-oracles"
        rm -rf "${WORK_TMP}"
        mkdir -p "${WORK_TMP}/ctqc_oracle/src"

        # ------------------------------------------------------------------
        # 1. Lineage 1: CTQC Rust Oracle CLI (links /work/crates/ctai-primitives)
        # ------------------------------------------------------------------
        cat > "${WORK_TMP}/ctqc_oracle/Cargo.toml" << "EOF"
[package]
name = "ctqc-oracle-cli"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
ctai-primitives = { path = "/work/crates/ctai-primitives" }
EOF

        cat > "${WORK_TMP}/ctqc_oracle/src/main.rs" << "EOF"
#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::process::ExitCode;

use ctai_primitives::hash::{kmac256, sha3_256, sha3_512, shake256};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::FrodoKem1344Shake;
use ctai_primitives::kem::ml_kem::{MlKem768Kem, MlKem1024Kem};
use ctai_primitives::sig::ed25519::Ed25519Sig;
use ctai_primitives::sig::ml_dsa::{MlDsa65Sig, MlDsa87Sig};
use ctai_primitives::sig::slh_dsa::{SlhDsaShake256fSig, SlhDsaShake256sSig};

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let (chunks, _) = s.as_bytes().as_chunks::<2>();
    for &[h, l] in chunks {
        let hi = char::from(h).to_digit(16).ok_or("bad hex")?;
        let lo = char::from(l).to_digit(16).ok_or("bad hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_arr<const N: usize>(s: &str) -> Result<[u8; N], String> {
    from_hex(s)?.try_into().map_err(|_| format!("expected {N} bytes"))
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.get(1).map(String::as_str).ok_or("missing subcommand")?;
    let arg = |i: usize| -> Result<&str, String> {
        args.get(i).map(String::as_str).ok_or_else(|| format!("missing arg {i}"))
    };

    match cmd {
        "mlkem768-keygen" => {
            let seed = hex_arr::<64>(arg(2)?)?;
            println!("{}", to_hex(&MlKem768Kem::public_key_from_seed(&seed)));
        }
        "mlkem768-encap" => {
            let pk = from_hex(arg(2)?)?;
            let rand = hex_arr::<32>(arg(3)?)?;
            let (ct, ss) = MlKem768Kem::encapsulate_deterministic(&pk, &rand)
                .map_err(|e| format!("{e:?}"))?;
            println!("{} {}", to_hex(&ct), to_hex(&ss));
        }
        "mlkem768-decap" => {
            let seed = hex_arr::<64>(arg(2)?)?;
            let ct = from_hex(arg(3)?)?;
            let ss = MlKem768Kem::decapsulate_from_seed(&seed, &ct)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&ss));
        }
        "mlkem1024-keygen" => {
            let seed = hex_arr::<64>(arg(2)?)?;
            println!("{}", to_hex(&MlKem1024Kem::public_key_from_seed(&seed)));
        }
        "mlkem1024-encap" => {
            let pk = from_hex(arg(2)?)?;
            let rand = hex_arr::<32>(arg(3)?)?;
            let (ct, ss) = MlKem1024Kem::encapsulate_deterministic(&pk, &rand)
                .map_err(|e| format!("{e:?}"))?;
            println!("{} {}", to_hex(&ct), to_hex(&ss));
        }
        "mlkem1024-decap" => {
            let seed = hex_arr::<64>(arg(2)?)?;
            let ct = from_hex(arg(3)?)?;
            let ss = MlKem1024Kem::decapsulate_from_seed(&seed, &ct)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&ss));
        }
        "frodo1344-keygen" => {
            let seed = hex_arr::<112>(arg(2)?)?;
            println!("{}", to_hex(&FrodoKem1344Shake::public_key_from_seed(&seed)));
        }
        "frodo1344-encap" => {
            let pk = from_hex(arg(2)?)?;
            let mu = hex_arr::<32>(arg(3)?)?;
            let salt = hex_arr::<64>(arg(4)?)?;
            let (ct, ss) = FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt)
                .map_err(|e| format!("{e:?}"))?;
            println!("{} {}", to_hex(&ct), to_hex(&ss));
        }
        "frodo1344-decap" => {
            let seed = hex_arr::<112>(arg(2)?)?;
            let ct = from_hex(arg(3)?)?;
            let ss = FrodoKem1344Shake::decapsulate_from_seed(&seed, &ct)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&ss));
        }
        "mldsa65-keygen" => {
            let seed = hex_arr::<32>(arg(2)?)?;
            println!("{}", to_hex(&MlDsa65Sig::verifying_key_from_seed(&seed)));
        }
        "mldsa65-sign" => {
            let seed = hex_arr::<32>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let rand = hex_arr::<32>(arg(5)?)?;
            let sig = MlDsa65Sig::sign_deterministic(&seed, &msg, &ctx, &rand)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&sig));
        }
        "mldsa65-verify" => {
            let vk = from_hex(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = from_hex(arg(5)?)?;
            match MlDsa65Sig::verify(&vk, &msg, &ctx, &sig) {
                Ok(()) => println!("OK"),
                Err(_) => println!("REJECT"),
            }
        }
        "mldsa87-keygen" => {
            let seed = hex_arr::<32>(arg(2)?)?;
            println!("{}", to_hex(&MlDsa87Sig::verifying_key_from_seed(&seed)));
        }
        "mldsa87-sign" => {
            let seed = hex_arr::<32>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let rand = hex_arr::<32>(arg(5)?)?;
            let sig = MlDsa87Sig::sign_deterministic(&seed, &msg, &ctx, &rand)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&sig));
        }
        "mldsa87-verify" => {
            let vk = from_hex(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = from_hex(arg(5)?)?;
            match MlDsa87Sig::verify(&vk, &msg, &ctx, &sig) {
                Ok(()) => println!("OK"),
                Err(_) => println!("REJECT"),
            }
        }
        "slh256f-keygen" => {
            let seed = hex_arr::<96>(arg(2)?)?;
            println!("{}", to_hex(&SlhDsaShake256fSig::verifying_key_from_seed(&seed)));
        }
        "slh256f-sign" => {
            let seed = hex_arr::<96>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = SlhDsaShake256fSig::sign_deterministic(&seed, &msg, &ctx, None)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&sig));
        }
        "slh256f-verify" => {
            let vk = from_hex(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = from_hex(arg(5)?)?;
            match SlhDsaShake256fSig::verify(&vk, &msg, &ctx, &sig) {
                Ok(()) => println!("OK"),
                Err(_) => println!("REJECT"),
            }
        }
        "slh256s-keygen" => {
            let seed = hex_arr::<96>(arg(2)?)?;
            println!("{}", to_hex(&SlhDsaShake256sSig::verifying_key_from_seed(&seed)));
        }
        "slh256s-sign" => {
            let seed = hex_arr::<96>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = SlhDsaShake256sSig::sign_deterministic(&seed, &msg, &ctx, None)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&sig));
        }
        "slh256s-verify" => {
            let vk = from_hex(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let ctx = from_hex(arg(4)?)?;
            let sig = from_hex(arg(5)?)?;
            match SlhDsaShake256sSig::verify(&vk, &msg, &ctx, &sig) {
                Ok(()) => println!("OK"),
                Err(_) => println!("REJECT"),
            }
        }
        "x25519-pub" => {
            let sk = hex_arr::<32>(arg(2)?)?;
            println!("{}", to_hex(&X25519DhKem::public_key_from_seed(&sk)));
        }
        "x25519-dh" => {
            let sk = hex_arr::<32>(arg(2)?)?;
            let peer = hex_arr::<32>(arg(3)?)?;
            println!("{}", to_hex(&X25519DhKem::raw_dh(&sk, &peer)));
        }
        "x448-pub" => {
            let sk = hex_arr::<56>(arg(2)?)?;
            println!("{}", to_hex(&X448DhKem::public_key_from_seed(&sk)));
        }
        "x448-dh" => {
            let sk = hex_arr::<56>(arg(2)?)?;
            let peer = hex_arr::<56>(arg(3)?)?;
            let (_ct, ss) = X448DhKem::encapsulate_deterministic(&peer, &sk)
                .map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&ss));
        }
        "ed25519-keygen" => {
            let sk = hex_arr::<32>(arg(2)?)?;
            println!("{}", to_hex(&Ed25519Sig::verifying_key_from_seed(&sk)));
        }
        "ed25519-sign" => {
            let sk = hex_arr::<32>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let sig = Ed25519Sig::sign(&sk, &msg).map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&sig));
        }
        "ed25519-verify" => {
            let vk = hex_arr::<32>(arg(2)?)?;
            let msg = from_hex(arg(3)?)?;
            let sig = hex_arr::<64>(arg(4)?)?;
            match Ed25519Sig::verify(&vk, &msg, &sig) {
                Ok(()) => println!("OK"),
                Err(_) => println!("REJECT"),
            }
        }
        "sha3-256" => {
            let data = from_hex(arg(2)?)?;
            println!("{}", to_hex(&sha3_256(&data)));
        }
        "sha3-512" => {
            let data = from_hex(arg(2)?)?;
            println!("{}", to_hex(&sha3_512(&data)));
        }
        "shake256" => {
            let data = from_hex(arg(2)?)?;
            let out_len: usize = arg(3)?.parse().map_err(|_| "bad len")?;
            let mut out = vec![0u8; out_len];
            shake256(&data, &mut out);
            println!("{}", to_hex(&out));
        }
        "kmac256" => {
            let key = from_hex(arg(2)?)?;
            let data = from_hex(arg(3)?)?;
            let custom = from_hex(arg(4)?)?;
            let out_len: usize = arg(5)?.parse().map_err(|_| "bad len")?;
            let mut out = vec![0u8; out_len];
            kmac256(&key, &data, &custom, &mut out).map_err(|e| format!("{e:?}"))?;
            println!("{}", to_hex(&out));
        }
        other => return Err(format!("unknown subcommand: {other}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ctqc-oracle error: {e}");
            ExitCode::FAILURE
        }
    }
}
EOF

        # ------------------------------------------------------------------
        # 2. Lineage 2: OpenSSL 3.5 LTS C Oracle (libcrypto)
        # ------------------------------------------------------------------
        cat > "${WORK_TMP}/openssl_oracle.c" << "EOF"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

static void die(const char *msg) {
    fprintf(stderr, "openssl_oracle FAIL: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static unsigned char *from_hex(const char *hex, size_t *out_len) {
    size_t n = strlen(hex);
    if (n % 2 != 0) die("odd hex length");
    *out_len = n / 2;
    unsigned char *buf = (unsigned char *)malloc(*out_len > 0 ? *out_len : 1);
    if (!buf) die("malloc");
    for (size_t i = 0; i < *out_len; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) die("bad hex");
        buf[i] = (unsigned char)v;
    }
    return buf;
}

static void print_hex(const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static EVP_PKEY *pkey_from_seed(const char *alg, const unsigned char *seed, size_t seed_len, int use_keygen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!ctx) die("pkey_from_seed ctx");
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string("seed", (void *)seed, seed_len),
        OSSL_PARAM_construct_end()
    };
    if (use_keygen) {
        if (EVP_PKEY_keygen_init(ctx) <= 0) die("keygen_init");
        if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) die("keygen set_params");
        if (EVP_PKEY_generate(ctx, &pkey) <= 0) die("generate");
    } else {
        if (EVP_PKEY_fromdata_init(ctx) <= 0) die("fromdata_init");
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) die("fromdata");
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY *pkey_from_pub(const char *alg, const unsigned char *pub, size_t pub_len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!ctx) die("pkey_from_pub ctx");
    if (EVP_PKEY_fromdata_init(ctx) <= 0) die("pub fromdata_init");
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, pub_len),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

int main(int argc, char **argv) {
    if (argc < 2) die("missing cmd");
    const char *cmd = argv[1];

    if (strcmp(cmd, "kem-keygen") == 0 && argc == 4) {
        size_t slen = 0;
        unsigned char *seed = from_hex(argv[3], &slen);
        EVP_PKEY *pkey = pkey_from_seed(argv[2], seed, slen, 0);
        unsigned char pk[2048];
        size_t pk_len = sizeof(pk);
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof(pk), &pk_len) <= 0)
            die("kem get pub");
        print_hex(pk, pk_len);
        printf("\n");
        EVP_PKEY_free(pkey);
        free(seed);
        return 0;
    }

    if (strcmp(cmd, "kem-encap") == 0 && (argc == 4 || argc == 5)) {
        size_t pk_len = 0;
        unsigned char *pk = from_hex(argv[3], &pk_len);
        EVP_PKEY *pkey = pkey_from_pub(argv[2], pk, pk_len);
        if (!pkey) {
            printf("REJECT\n");
            free(pk);
            return 0;
        }
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        if (!ectx) die("kem ectx");
        unsigned char *ikme = NULL;
        size_t ikme_len = 0;
        OSSL_PARAM eparams[2] = { OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end() };
        if (argc == 5 && strlen(argv[4]) > 0) {
            ikme = from_hex(argv[4], &ikme_len);
            eparams[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, ikme, ikme_len);
        }
        if (EVP_PKEY_encapsulate_init(ectx, eparams) <= 0) {
            printf("REJECT\n");
            EVP_PKEY_CTX_free(ectx);
            EVP_PKEY_free(pkey);
            free(ikme);
            free(pk);
            return 0;
        }
        unsigned char ct[2048], ss[64];
        size_t ct_len = sizeof(ct), ss_len = sizeof(ss);
        if (EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss, &ss_len) <= 0) {
            printf("REJECT\n");
        } else {
            print_hex(ct, ct_len);
            printf(" ");
            print_hex(ss, ss_len);
            printf("\n");
        }
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(pkey);
        free(ikme);
        free(pk);
        return 0;
    }

    if (strcmp(cmd, "kem-decap") == 0 && argc == 5) {
        size_t slen = 0, ct_len = 0;
        unsigned char *seed = from_hex(argv[3], &slen);
        unsigned char *ct = from_hex(argv[4], &ct_len);
        EVP_PKEY *pkey = pkey_from_seed(argv[2], seed, slen, 0);
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        if (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) die("decap_init");
        unsigned char ss[64];
        size_t ss_len = sizeof(ss);
        if (EVP_PKEY_decapsulate(dctx, ss, &ss_len, ct, ct_len) <= 0) die("decap");
        print_hex(ss, ss_len);
        printf("\n");
        EVP_PKEY_CTX_free(dctx);
        EVP_PKEY_free(pkey);
        free(seed);
        free(ct);
        return 0;
    }

    if (strcmp(cmd, "pqc-sig-keygen") == 0 && argc == 5) {
        size_t slen = 0;
        unsigned char *seed = from_hex(argv[3], &slen);
        int use_keygen = atoi(argv[4]);
        EVP_PKEY *pkey = pkey_from_seed(argv[2], seed, slen, use_keygen);
        unsigned char vk[4096];
        size_t vk_len = sizeof(vk);
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, vk, sizeof(vk), &vk_len) <= 0)
            die("sig get pub");
        print_hex(vk, vk_len);
        printf("\n");
        EVP_PKEY_free(pkey);
        free(seed);
        return 0;
    }

    if (strcmp(cmd, "pqc-sig-sign") == 0 && argc == 8) {
        const char *alg = argv[2];
        size_t slen = 0, mlen = 0, clen = 0;
        unsigned char *seed = from_hex(argv[3], &slen);
        int use_keygen = atoi(argv[4]);
        unsigned char *msg = from_hex(argv[5], &mlen);
        unsigned char *ctx = from_hex(argv[6], &clen);
        int det = atoi(argv[7]);
        EVP_PKEY *pkey = pkey_from_seed(alg, seed, slen, use_keygen);
        EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        EVP_SIGNATURE *sigalg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
        if (!sctx || !sigalg) die("sigalg");
        OSSL_PARAM sparams[3] = {
            OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
            OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen),
            OSSL_PARAM_construct_end()
        };
        if (EVP_PKEY_sign_message_init(sctx, sigalg, sparams) <= 0) die("sign_message_init");
        size_t sig_len = 0;
        if (EVP_PKEY_sign(sctx, NULL, &sig_len, msg, mlen) <= 0) die("sign size");
        unsigned char *sig = (unsigned char *)malloc(sig_len);
        if (!sig) die("malloc sig");
        if (EVP_PKEY_sign(sctx, sig, &sig_len, msg, mlen) <= 0) die("sign");
        print_hex(sig, sig_len);
        printf("\n");
        free(sig);
        EVP_SIGNATURE_free(sigalg);
        EVP_PKEY_CTX_free(sctx);
        EVP_PKEY_free(pkey);
        free(seed); free(msg); free(ctx);
        return 0;
    }

    if (strcmp(cmd, "pqc-sig-verify") == 0 && argc == 7) {
        const char *alg = argv[2];
        size_t vk_len = 0, mlen = 0, clen = 0, sig_len = 0;
        unsigned char *vk = from_hex(argv[3], &vk_len);
        unsigned char *msg = from_hex(argv[4], &mlen);
        unsigned char *ctx = from_hex(argv[5], &clen);
        unsigned char *sig = from_hex(argv[6], &sig_len);
        EVP_PKEY *pkey = pkey_from_pub(alg, vk, vk_len);
        if (!pkey) {
            printf("REJECT\n");
            free(vk); free(msg); free(ctx); free(sig);
            return 0;
        }
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        EVP_SIGNATURE *sigalg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
        if (!vctx || !sigalg) die("vctx");
        OSSL_PARAM vparams[2] = {
            OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen),
            OSSL_PARAM_construct_end()
        };
        if (EVP_PKEY_verify_message_init(vctx, sigalg, vparams) <= 0) {
            printf("REJECT\n");
        } else {
            int ok = EVP_PKEY_verify(vctx, sig, sig_len, msg, mlen);
            printf("%s\n", ok == 1 ? "OK" : "REJECT");
        }
        EVP_SIGNATURE_free(sigalg);
        EVP_PKEY_CTX_free(vctx);
        EVP_PKEY_free(pkey);
        free(vk); free(msg); free(ctx); free(sig);
        return 0;
    }

    if ((strcmp(cmd, "x25519-pub") == 0 || strcmp(cmd, "x448-pub") == 0) && argc == 3) {
        int type = (strcmp(cmd, "x25519-pub") == 0) ? EVP_PKEY_X25519 : EVP_PKEY_X448;
        size_t slen = 0;
        unsigned char *sk = from_hex(argv[2], &slen);
        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(type, NULL, sk, slen);
        if (!pkey) die("raw priv");
        unsigned char pub[64];
        size_t pub_len = sizeof(pub);
        if (EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) <= 0) die("raw pub");
        print_hex(pub, pub_len);
        printf("\n");
        EVP_PKEY_free(pkey);
        free(sk);
        return 0;
    }

    if ((strcmp(cmd, "x25519-dh") == 0 || strcmp(cmd, "x448-dh") == 0) && argc == 4) {
        int type = (strcmp(cmd, "x25519-dh") == 0) ? EVP_PKEY_X25519 : EVP_PKEY_X448;
        size_t slen = 0, plen = 0;
        unsigned char *sk = from_hex(argv[2], &slen);
        unsigned char *peer_b = from_hex(argv[3], &plen);
        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(type, NULL, sk, slen);
        EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(type, NULL, peer_b, plen);
        if (!pkey || !peer) die("dh keys");
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
        if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, peer) <= 0)
            die("dh init");
        unsigned char ss[64];
        size_t ss_len = sizeof(ss);
        if (EVP_PKEY_derive(ctx, ss, &ss_len) <= 0) die("dh derive");
        print_hex(ss, ss_len);
        printf("\n");
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
        free(sk); free(peer_b);
        return 0;
    }

    if (strcmp(cmd, "ed25519-keygen") == 0 && argc == 3) {
        size_t slen = 0;
        unsigned char *sk = from_hex(argv[2], &slen);
        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, slen);
        if (!pkey) die("ed25519 priv");
        unsigned char vk[32];
        size_t vk_len = sizeof(vk);
        if (EVP_PKEY_get_raw_public_key(pkey, vk, &vk_len) <= 0) die("ed25519 pub");
        print_hex(vk, vk_len);
        printf("\n");
        EVP_PKEY_free(pkey);
        free(sk);
        return 0;
    }

    if (strcmp(cmd, "ed25519-sign") == 0 && argc == 4) {
        size_t slen = 0, mlen = 0;
        unsigned char *sk = from_hex(argv[2], &slen);
        unsigned char *msg = from_hex(argv[3], &mlen);
        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, slen);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        if (!pkey || !mctx || EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) <= 0) die("ed sign init");
        unsigned char sig[64];
        size_t sig_len = sizeof(sig);
        if (EVP_DigestSign(mctx, sig, &sig_len, msg, mlen) <= 0) die("ed sign");
        print_hex(sig, sig_len);
        printf("\n");
        EVP_MD_CTX_free(mctx);
        EVP_PKEY_free(pkey);
        free(sk); free(msg);
        return 0;
    }

    if (strcmp(cmd, "ed25519-verify") == 0 && argc == 5) {
        size_t vk_len = 0, mlen = 0, sig_len = 0;
        unsigned char *vk = from_hex(argv[2], &vk_len);
        unsigned char *msg = from_hex(argv[3], &mlen);
        unsigned char *sig = from_hex(argv[4], &sig_len);
        EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, vk, vk_len);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        if (!pkey || !mctx || EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) <= 0) {
            printf("REJECT\n");
        } else {
            int ok = EVP_DigestVerify(mctx, sig, sig_len, msg, mlen);
            printf("%s\n", ok == 1 ? "OK" : "REJECT");
        }
        EVP_MD_CTX_free(mctx);
        EVP_PKEY_free(pkey);
        free(vk); free(msg); free(sig);
        return 0;
    }

    if ((strcmp(cmd, "sha3-256") == 0 || strcmp(cmd, "sha3-512") == 0) && argc == 3) {
        const char *alg = (strcmp(cmd, "sha3-256") == 0) ? "SHA3-256" : "SHA3-512";
        size_t dlen = 0;
        unsigned char *data = from_hex(argv[2], &dlen);
        EVP_MD *md = EVP_MD_fetch(NULL, alg, NULL);
        unsigned char out[64];
        unsigned int olen = 0;
        if (!md || !EVP_Digest(data, dlen, out, &olen, md, NULL)) die("sha3");
        print_hex(out, olen);
        printf("\n");
        EVP_MD_free(md);
        free(data);
        return 0;
    }

    if (strcmp(cmd, "shake256") == 0 && argc == 4) {
        size_t dlen = 0;
        unsigned char *data = from_hex(argv[2], &dlen);
        size_t olen = (size_t)strtoul(argv[3], NULL, 10);
        unsigned char *out = (unsigned char *)malloc(olen > 0 ? olen : 1);
        EVP_MD *md = EVP_MD_fetch(NULL, "SHAKE256", NULL);
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!out || !md || !ctx || EVP_DigestInit_ex(ctx, md, NULL) <= 0
            || EVP_DigestUpdate(ctx, data, dlen) <= 0
            || EVP_DigestFinalXOF(ctx, out, olen) <= 0) die("shake256");
        print_hex(out, olen);
        printf("\n");
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        free(out); free(data);
        return 0;
    }

    if (strcmp(cmd, "kmac256") == 0 && argc == 6) {
        size_t klen = 0, dlen = 0, clen = 0;
        unsigned char *key = from_hex(argv[2], &klen);
        unsigned char *data = from_hex(argv[3], &dlen);
        unsigned char *custom = from_hex(argv[4], &clen);
        size_t olen = (size_t)strtoul(argv[5], NULL, 10);
        unsigned char *out = (unsigned char *)malloc(olen > 0 ? olen : 1);
        EVP_MAC *mac = EVP_MAC_fetch(NULL, "KMAC-256", NULL);
        EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(mac);
        OSSL_PARAM params[3] = {
            OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, custom, clen),
            OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &olen),
            OSSL_PARAM_construct_end()
        };
        size_t actual_len = 0;
        if (!out || !mac || !mctx
            || EVP_MAC_init(mctx, key, klen, params) <= 0
            || EVP_MAC_update(mctx, data, dlen) <= 0
            || EVP_MAC_final(mctx, out, &actual_len, olen) <= 0) die("kmac256");
        print_hex(out, actual_len);
        printf("\n");
        EVP_MAC_CTX_free(mctx);
        EVP_MAC_free(mac);
        free(out); free(key); free(data); free(custom);
        return 0;
    }

    die("unknown command or bad arg count");
    return 1;
}
EOF

        # ------------------------------------------------------------------
        # 3. Lineage 3: Botan 3.x C++ Oracle (libbotan-3)
        # ------------------------------------------------------------------
        cat > "${WORK_TMP}/botan_oracle.cpp" << "EOF"
#include <botan/ed25519.h>
#include <botan/frodokem.h>
#include <botan/hex.h>
#include <botan/ml_dsa.h>
#include <botan/ml_kem.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/slh_dsa.h>
#include <botan/system_rng.h>
#include <botan/x25519.h>
#include <botan/x448.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

class FixedBytesRNG final : public Botan::RandomNumberGenerator {
public:
    explicit FixedBytesRNG(std::vector<uint8_t> data) : m_data(std::move(data)), m_pos(0) {}
    void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t>) override {
        for (size_t i = 0; i < output.size(); ++i) {
            if (m_pos >= m_data.size()) throw std::runtime_error("FixedBytesRNG exhausted");
            output[i] = m_data[m_pos++];
        }
    }
    bool accepts_input() const override { return false; }
    std::string name() const override { return "FixedBytesRNG"; }
    bool is_seeded() const override { return true; }
    void clear() override { m_pos = 0; }
private:
    std::vector<uint8_t> m_data;
    size_t m_pos;
};

static std::vector<uint8_t> from_hex(const std::string& s) {
    return Botan::hex_decode(s);
}

static std::string to_hex(std::span<const uint8_t> d) {
    return Botan::hex_encode(d, false);
}

int main(int argc, char** argv) {
    try {
        if (argc < 2) throw std::runtime_error("missing cmd");
        const std::string cmd = argv[1];
        Botan::System_RNG sys_rng;

        if (cmd == "frodo1344-keygen" && argc == 3) {
            FixedBytesRNG rng(from_hex(argv[2]));
            Botan::FrodoKEM_PrivateKey sk(rng, Botan::FrodoKEMMode::FrodoKEM1344_SHAKE);
            std::cout << to_hex(sk.raw_public_key_bits()) << "\n";
            return 0;
        }
        if (cmd == "frodo1344-encap" && (argc == 3 || argc == 4)) {
            Botan::FrodoKEM_PublicKey pk(from_hex(argv[2]), Botan::FrodoKEMMode::FrodoKEM1344_SHAKE);
            Botan::PK_KEM_Encryptor enc(pk, "Raw");
            if (argc == 4 && std::string(argv[3]).size() > 0) {
                FixedBytesRNG rng(from_hex(argv[3]));
                auto r = enc.encrypt(rng, 0);
                std::cout << to_hex(r.encapsulated_shared_key()) << " " << to_hex(r.shared_key()) << "\n";
            } else {
                auto r = enc.encrypt(sys_rng, 0);
                std::cout << to_hex(r.encapsulated_shared_key()) << " " << to_hex(r.shared_key()) << "\n";
            }
            return 0;
        }
        if (cmd == "frodo1344-decap" && argc == 4) {
            FixedBytesRNG rng(from_hex(argv[2]));
            Botan::FrodoKEM_PrivateKey sk(rng, Botan::FrodoKEMMode::FrodoKEM1344_SHAKE);
            Botan::PK_KEM_Decryptor dec(sk, sys_rng, "Raw");
            auto ss = dec.decrypt(from_hex(argv[3]), 0);
            std::cout << to_hex(ss) << "\n";
            return 0;
        }
        if ((cmd == "mlkem768-encap" || cmd == "mlkem1024-encap") && argc == 3) {
            auto mode = (cmd == "mlkem768-encap") ? Botan::ML_KEM_Mode::ML_KEM_768
                                                  : Botan::ML_KEM_Mode::ML_KEM_1024;
            Botan::ML_KEM_PublicKey pk(from_hex(argv[2]), mode);
            Botan::PK_KEM_Encryptor enc(pk, "Raw");
            auto r = enc.encrypt(sys_rng, 0);
            std::cout << to_hex(r.encapsulated_shared_key()) << " " << to_hex(r.shared_key()) << "\n";
            return 0;
        }
        if ((cmd == "mlkem768-decap" || cmd == "mlkem1024-decap") && argc == 4) {
            auto mode = (cmd == "mlkem768-decap") ? Botan::ML_KEM_Mode::ML_KEM_768
                                                  : Botan::ML_KEM_Mode::ML_KEM_1024;
            Botan::ML_KEM_PrivateKey sk(from_hex(argv[2]), mode);
            Botan::PK_KEM_Decryptor dec(sk, sys_rng, "Raw");
            auto ss = dec.decrypt(from_hex(argv[3]), 0);
            std::cout << to_hex(ss) << "\n";
            return 0;
        }
        if ((cmd == "mldsa65-sign" || cmd == "mldsa87-sign") && argc == 4) {
            auto mode = (cmd == "mldsa65-sign") ? Botan::ML_DSA_Mode::ML_DSA_6x5
                                                : Botan::ML_DSA_Mode::ML_DSA_8x7;
            Botan::ML_DSA_PrivateKey sk(from_hex(argv[2]), mode);
            Botan::PK_Signer signer(sk, sys_rng, "Randomized");
            auto msg = from_hex(argv[3]);
            auto sig = signer.sign_message(msg, sys_rng);
            std::cout << to_hex(sig) << "\n";
            return 0;
        }
        if ((cmd == "mldsa65-verify" || cmd == "mldsa87-verify") && argc == 5) {
            auto mode = (cmd == "mldsa65-verify") ? Botan::ML_DSA_Mode::ML_DSA_6x5
                                                  : Botan::ML_DSA_Mode::ML_DSA_8x7;
            Botan::ML_DSA_PublicKey vk(from_hex(argv[2]), mode);
            Botan::PK_Verifier verifier(vk, "");
            auto msg = from_hex(argv[3]);
            auto sig = from_hex(argv[4]);
            bool ok = verifier.verify_message(msg, sig);
            std::cout << (ok ? "OK" : "REJECT") << "\n";
            return 0;
        }
        if ((cmd == "slh256f-sign" || cmd == "slh256s-sign") && argc == 4) {
            const std::string name = (cmd == "slh256f-sign") ? "SLH-DSA-SHAKE-256f"
                                                             : "SLH-DSA-SHAKE-256s";
            FixedBytesRNG rng(from_hex(argv[2]));
            Botan::SLH_DSA_PrivateKey sk(rng, Botan::SLH_DSA_Parameters::create(name));
            Botan::PK_Signer signer(sk, sys_rng, "Deterministic");
            auto msg = from_hex(argv[3]);
            auto sig = signer.sign_message(msg, sys_rng);
            std::cout << to_hex(sig) << "\n";
            return 0;
        }
        if ((cmd == "slh256f-verify" || cmd == "slh256s-verify") && argc == 5) {
            const std::string name = (cmd == "slh256f-verify") ? "SLH-DSA-SHAKE-256f"
                                                               : "SLH-DSA-SHAKE-256s";
            Botan::SLH_DSA_PublicKey vk(from_hex(argv[2]), Botan::SLH_DSA_Parameters::create(name));
            Botan::PK_Verifier verifier(vk, "");
            auto msg = from_hex(argv[3]);
            auto sig = from_hex(argv[4]);
            bool ok = verifier.verify_message(msg, sig);
            std::cout << (ok ? "OK" : "REJECT") << "\n";
            return 0;
        }
        if (cmd == "x25519-dh" && argc == 4) {
            Botan::X25519_PrivateKey sk(from_hex(argv[2]));
            Botan::PK_Key_Agreement ka(sk, sys_rng, "Raw");
            auto peer = from_hex(argv[3]);
            auto ss = ka.derive_key(32, peer);
            std::cout << to_hex(ss.bits_of()) << "\n";
            return 0;
        }
        if (cmd == "x448-dh" && argc == 4) {
            Botan::X448_PrivateKey sk(from_hex(argv[2]));
            Botan::PK_Key_Agreement ka(sk, sys_rng, "Raw");
            auto peer = from_hex(argv[3]);
            auto ss = ka.derive_key(56, peer);
            std::cout << to_hex(ss.bits_of()) << "\n";
            return 0;
        }
        if (cmd == "ed25519-verify" && argc == 5) {
            Botan::Ed25519_PublicKey vk(from_hex(argv[2]));
            Botan::PK_Verifier verifier(vk, "Pure");
            auto msg = from_hex(argv[3]);
            auto sig = from_hex(argv[4]);
            bool ok = verifier.verify_message(msg, sig);
            std::cout << (ok ? "OK" : "REJECT") << "\n";
            return 0;
        }
        throw std::runtime_error("unknown botan_oracle cmd: " + cmd);
    } catch (const std::exception& ex) {
        std::cerr << "botan_oracle FAIL: " << ex.what() << "\n";
        return 1;
    }
}
EOF

        echo "=== [oracles-docker] Building independent C / C++ / Rust oracle binaries ==="
        gcc -O2 "${WORK_TMP}/openssl_oracle.c" -o "${WORK_TMP}/openssl_oracle" -lcrypto
        g++ -std=c++20 -O2 "${WORK_TMP}/botan_oracle.cpp" -o "${WORK_TMP}/botan_oracle" \
            -I/usr/include/botan-3 -lbotan-3

        cp /work/Cargo.lock "${WORK_TMP}/ctqc_oracle/Cargo.lock"
        CARGO_TARGET_DIR=/tmp/ctai-oracle-target \
            cargo build --manifest-path "${WORK_TMP}/ctqc_oracle/Cargo.toml" --release --quiet
        CTQC_BIN="/tmp/ctai-oracle-target/release/ctqc-oracle-cli"

        # ------------------------------------------------------------------
        # 4. Live Bidirectional Cross-Check Driver (CTQC <-> OpenSSL <-> Botan)
        # ------------------------------------------------------------------
        cat > "${WORK_TMP}/run_cross_checks.py" << "EOF"
import os
import subprocess
import sys

CTQC = "/tmp/ctai-oracle-target/release/ctqc-oracle-cli"
OSSL = "/tmp/ctai-oracles/openssl_oracle"
BOTAN = "/tmp/ctai-oracles/botan_oracle"

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {cmd[0]} {cmd[1]}\nSTDERR: {p.stderr}")
    return p.stdout.strip()

def check_eq(label, actual, expected):
    if actual != expected:
        raise AssertionError(
            f"ORACLE MISMATCH [{label}]:\n  actual={actual[:128]} (len={len(actual)})\n"
            f"  expect={expected[:128]} (len={len(expected)})"
        )

def flip_hex_byte(hex_str, byte_idx, mask=0x01):
    b = bytearray.fromhex(hex_str)
    b[byte_idx] ^= mask
    return b.hex()

passed = []

# ----------------------------------------------------------------------------
# A. ML-KEM-768 & ML-KEM-1024: CTQC <-> OpenSSL 3.5 <-> Botan 3.12
# ----------------------------------------------------------------------------
for name, ctqc_pfx, ossl_alg, botan_pfx in [
    ("ML-KEM-768", "mlkem768", "ML-KEM-768", "mlkem768"),
    ("ML-KEM-1024", "mlkem1024", "ML-KEM-1024", "mlkem1024"),
]:
    seed = os.urandom(64).hex()
    ikme = os.urandom(32).hex()

    pk_ctqc = run([CTQC, f"{ctqc_pfx}-keygen", seed])
    pk_ossl = run([OSSL, "kem-keygen", ossl_alg, seed])
    check_eq(f"{name} pk CTQC==OpenSSL", pk_ctqc, pk_ossl)

    # Deterministic encap bit-for-bit identical CTQC == OpenSSL
    ct_c, ss_c = run([CTQC, f"{ctqc_pfx}-encap", pk_ctqc, ikme]).split()
    ct_o_det, ss_o_det = run([OSSL, "kem-encap", ossl_alg, pk_ctqc, ikme]).split()
    check_eq(f"{name} det ct CTQC==OpenSSL", ct_c, ct_o_det)
    check_eq(f"{name} det ss CTQC==OpenSSL", ss_c, ss_o_det)

    # Bidirectional: CTQC encap -> OpenSSL decap AND Botan decap
    check_eq(f"{name} CTQC->OpenSSL decap", run([OSSL, "kem-decap", ossl_alg, seed, ct_c]), ss_c)
    check_eq(f"{name} CTQC->Botan decap", run([BOTAN, f"{botan_pfx}-decap", seed, ct_c]), ss_c)

    # Bidirectional: OpenSSL live random encap -> CTQC decap
    ct_o_rnd, ss_o_rnd = run([OSSL, "kem-encap", ossl_alg, pk_ctqc, ""]).split()
    check_eq(f"{name} OpenSSL(rnd)->CTQC decap", run([CTQC, f"{ctqc_pfx}-decap", seed, ct_o_rnd]), ss_o_rnd)

    # Bidirectional: Botan live random encap -> CTQC decap
    ct_b_rnd, ss_b_rnd = run([BOTAN, f"{botan_pfx}-encap", pk_ctqc]).split()
    check_eq(f"{name} Botan(rnd)->CTQC decap", run([CTQC, f"{ctqc_pfx}-decap", seed, ct_b_rnd]), ss_b_rnd)

    # Tampered ciphertext FO implicit rejection CTQC == OpenSSL == Botan
    bad_ct = flip_hex_byte(ct_c, 0, 0x01)
    rej_c = run([CTQC, f"{ctqc_pfx}-decap", seed, bad_ct])
    rej_o = run([OSSL, "kem-decap", ossl_alg, seed, bad_ct])
    rej_b = run([BOTAN, f"{botan_pfx}-decap", seed, bad_ct])
    assert rej_c != ss_c, f"{name} tamper did not change shared secret"
    check_eq(f"{name} implicit-reject CTQC==OpenSSL", rej_c, rej_o)
    check_eq(f"{name} implicit-reject CTQC==Botan", rej_c, rej_b)

    passed.append(f"{name} (CTQC <-> OpenSSL 3.5 <-> Botan 3.12)")

# ----------------------------------------------------------------------------
# B. FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2): CTQC <-> Botan 3.12
# ----------------------------------------------------------------------------
frodo_seed = os.urandom(112).hex()
frodo_mu = os.urandom(32).hex()
frodo_salt = os.urandom(64).hex()

fpk_ctqc = run([CTQC, "frodo1344-keygen", frodo_seed])
fpk_botan = run([BOTAN, "frodo1344-keygen", frodo_seed])
check_eq("FrodoKEM-1344-SHAKE pk CTQC==Botan", fpk_ctqc, fpk_botan)

# Deterministic encap bit-for-bit identical CTQC == Botan
fct_c, fss_c = run([CTQC, "frodo1344-encap", fpk_ctqc, frodo_mu, frodo_salt]).split()
fct_b_det, fss_b_det = run([BOTAN, "frodo1344-encap", fpk_ctqc, frodo_mu + frodo_salt]).split()
check_eq("FrodoKEM-1344-SHAKE det ct CTQC==Botan", fct_c, fct_b_det)
check_eq("FrodoKEM-1344-SHAKE det ss CTQC==Botan", fss_c, fss_b_det)

# Live bidirectional: CTQC encap -> Botan decap, Botan(System_RNG) encap -> CTQC decap
check_eq("FrodoKEM-1344-SHAKE CTQC->Botan decap", run([BOTAN, "frodo1344-decap", frodo_seed, fct_c]), fss_c)
fct_b_rnd, fss_b_rnd = run([BOTAN, "frodo1344-encap", fpk_ctqc]).split()
check_eq("FrodoKEM-1344-SHAKE Botan(rnd)->CTQC decap", run([CTQC, "frodo1344-decap", frodo_seed, fct_b_rnd]), fss_b_rnd)

# Multi-offset ciphertext tamper (c1, c2, salt) implicit rejection CTQC == Botan
for offset in [0, 21504, 21695]:
    bad_fct = flip_hex_byte(fct_c, offset, 0x01)
    frej_c = run([CTQC, "frodo1344-decap", frodo_seed, bad_fct])
    frej_b = run([BOTAN, "frodo1344-decap", frodo_seed, bad_fct])
    assert frej_c != fss_c, "FrodoKEM tamper did not change shared secret"
    check_eq(f"FrodoKEM-1344-SHAKE implicit-reject@{offset} CTQC==Botan", frej_c, frej_b)

passed.append("FrodoKEM-1344-SHAKE (CTQC <-> Botan 3.12)")

# ----------------------------------------------------------------------------
# C. ML-DSA-65 & ML-DSA-87: CTQC <-> OpenSSL 3.5 <-> Botan 3.12 (incl. NUL ctx)
# ----------------------------------------------------------------------------
msg_nul = b"oracle\x00message\x00payload".hex()
ctx_empty = b"".hex()
ctx_nul_a = b"ctx\x00a".hex()
ctx_nul_b = b"ctx\x00b".hex()
ctx_255 = bytes(((i * 11 + 3) & 0xFF) if i != 17 else 0x00 for i in range(255)).hex()
zero_rand = ("00" * 32)

for name, ctqc_pfx, ossl_alg, botan_pfx in [
    ("ML-DSA-65", "mldsa65", "ML-DSA-65", "mldsa65"),
    ("ML-DSA-87", "mldsa87", "ML-DSA-87", "mldsa87"),
]:
    seed = os.urandom(32).hex()
    vk_c = run([CTQC, f"{ctqc_pfx}-keygen", seed])
    vk_o = run([OSSL, "pqc-sig-keygen", ossl_alg, seed, "0"])
    check_eq(f"{name} vk CTQC==OpenSSL", vk_c, vk_o)

    for tag, ctx_h in [("empty", ctx_empty), ("nul", ctx_nul_a), ("ctx255", ctx_255)]:
        sig_c = run([CTQC, f"{ctqc_pfx}-sign", seed, msg_nul, ctx_h, zero_rand])
        sig_o = run([OSSL, "pqc-sig-sign", ossl_alg, seed, "0", msg_nul, ctx_h, "1"])
        check_eq(f"{name} det sig ({tag}) CTQC==OpenSSL", sig_c, sig_o)
        check_eq(f"{name} CTQC->OpenSSL verify ({tag})",
                 run([OSSL, "pqc-sig-verify", ossl_alg, vk_c, msg_nul, ctx_h, sig_c]), "OK")

    # OpenSSL live hedged sign (NUL ctx) -> CTQC verify & wrong NUL ctx reject
    sig_o_hedged = run([OSSL, "pqc-sig-sign", ossl_alg, seed, "0", msg_nul, ctx_nul_a, "0"])
    check_eq(f"{name} OpenSSL(hedged)->CTQC verify",
             run([CTQC, f"{ctqc_pfx}-verify", vk_c, msg_nul, ctx_nul_a, sig_o_hedged]), "OK")
    check_eq(f"{name} OpenSSL(hedged) wrong NUL ctx rejected by CTQC",
             run([CTQC, f"{ctqc_pfx}-verify", vk_c, msg_nul, ctx_nul_b, sig_o_hedged]), "REJECT")
    check_eq(f"{name} wrong NUL ctx rejected by OpenSSL",
             run([OSSL, "pqc-sig-verify", ossl_alg, vk_c, msg_nul, ctx_nul_b, sig_o_hedged]), "REJECT")

    # Bidirectional CTQC <-> Botan (empty ctx)
    sig_c_empty = run([CTQC, f"{ctqc_pfx}-sign", seed, msg_nul, ctx_empty, os.urandom(32).hex()])
    check_eq(f"{name} CTQC->Botan verify",
             run([BOTAN, f"{botan_pfx}-verify", vk_c, msg_nul, sig_c_empty]), "OK")
    sig_b_rnd = run([BOTAN, f"{botan_pfx}-sign", seed, msg_nul])
    check_eq(f"{name} Botan(rnd)->CTQC verify",
             run([CTQC, f"{ctqc_pfx}-verify", vk_c, msg_nul, ctx_empty, sig_b_rnd]), "OK")

    passed.append(f"{name} (CTQC <-> OpenSSL 3.5 <-> Botan 3.12)")

# ----------------------------------------------------------------------------
# D. SLH-DSA-SHAKE-256f & 256s: CTQC <-> OpenSSL 3.5 <-> Botan 3.12
# ----------------------------------------------------------------------------
for name, ctqc_pfx, ossl_alg, botan_pfx in [
    ("SLH-DSA-SHAKE-256f", "slh256f", "SLH-DSA-SHAKE-256f", "slh256f"),
    ("SLH-DSA-SHAKE-256s", "slh256s", "SLH-DSA-SHAKE-256s", "slh256s"),
]:
    seed = os.urandom(96).hex()
    vk_c = run([CTQC, f"{ctqc_pfx}-keygen", seed])
    vk_o = run([OSSL, "pqc-sig-keygen", ossl_alg, seed, "1"])
    check_eq(f"{name} vk CTQC==OpenSSL", vk_c, vk_o)

    # Empty ctx: CTQC == OpenSSL == Botan byte-for-byte
    sig_c_empty = run([CTQC, f"{ctqc_pfx}-sign", seed, msg_nul, ctx_empty])
    sig_o_empty = run([OSSL, "pqc-sig-sign", ossl_alg, seed, "1", msg_nul, ctx_empty, "1"])
    sig_b_empty = run([BOTAN, f"{botan_pfx}-sign", seed, msg_nul])
    check_eq(f"{name} det sig (empty) CTQC==OpenSSL", sig_c_empty, sig_o_empty)
    check_eq(f"{name} det sig (empty) CTQC==Botan", sig_c_empty, sig_b_empty)
    check_eq(f"{name} CTQC->OpenSSL verify",
             run([OSSL, "pqc-sig-verify", ossl_alg, vk_c, msg_nul, ctx_empty, sig_c_empty]), "OK")
    check_eq(f"{name} CTQC->Botan verify",
             run([BOTAN, f"{botan_pfx}-verify", vk_c, msg_nul, sig_c_empty]), "OK")
    check_eq(f"{name} Botan->CTQC verify",
             run([CTQC, f"{ctqc_pfx}-verify", vk_c, msg_nul, ctx_empty, sig_b_empty]), "OK")

    # NUL-embedded ctx: CTQC == OpenSSL byte-for-byte + reject wrong NUL ctx
    sig_c_nul = run([CTQC, f"{ctqc_pfx}-sign", seed, msg_nul, ctx_nul_a])
    sig_o_nul = run([OSSL, "pqc-sig-sign", ossl_alg, seed, "1", msg_nul, ctx_nul_a, "1"])
    check_eq(f"{name} det sig (nul ctx) CTQC==OpenSSL", sig_c_nul, sig_o_nul)
    check_eq(f"{name} CTQC->OpenSSL verify (nul ctx)",
             run([OSSL, "pqc-sig-verify", ossl_alg, vk_c, msg_nul, ctx_nul_a, sig_c_nul]), "OK")
    check_eq(f"{name} wrong NUL ctx rejected by OpenSSL",
             run([OSSL, "pqc-sig-verify", ossl_alg, vk_c, msg_nul, ctx_nul_b, sig_c_nul]), "REJECT")
    check_eq(f"{name} wrong NUL ctx rejected by CTQC",
             run([CTQC, f"{ctqc_pfx}-verify", vk_c, msg_nul, ctx_nul_b, sig_o_nul]), "REJECT")

    passed.append(f"{name} (CTQC <-> OpenSSL 3.5 <-> Botan 3.12)")

# ----------------------------------------------------------------------------
# E. Classical Curves (X25519, X448, Ed25519): CTQC <-> OpenSSL 3.5 <-> Botan 3.12
# ----------------------------------------------------------------------------
for name, sk_len in [("x25519", 32), ("x448", 56)]:
    sk_a = os.urandom(sk_len).hex()
    sk_b = os.urandom(sk_len).hex()
    pk_a_c = run([CTQC, f"{name}-pub", sk_a])
    pk_a_o = run([OSSL, f"{name}-pub", sk_a])
    pk_b_o = run([OSSL, f"{name}-pub", sk_b])
    check_eq(f"{name} pk CTQC==OpenSSL", pk_a_c, pk_a_o)

    ss_c = run([CTQC, f"{name}-dh", sk_a, pk_b_o])
    ss_o = run([OSSL, f"{name}-dh", sk_b, pk_a_c])
    ss_b = run([BOTAN, f"{name}-dh", sk_b, pk_a_c])
    check_eq(f"{name} DH CTQC==OpenSSL", ss_c, ss_o)
    check_eq(f"{name} DH CTQC==Botan", ss_c, ss_b)
    passed.append(f"{name.upper()} (CTQC <-> OpenSSL 3.5 <-> Botan 3.12)")

ed_sk = os.urandom(32).hex()
ed_vk_c = run([CTQC, "ed25519-keygen", ed_sk])
ed_vk_o = run([OSSL, "ed25519-keygen", ed_sk])
check_eq("Ed25519 vk CTQC==OpenSSL", ed_vk_c, ed_vk_o)
ed_sig_c = run([CTQC, "ed25519-sign", ed_sk, msg_nul])
ed_sig_o = run([OSSL, "ed25519-sign", ed_sk, msg_nul])
check_eq("Ed25519 sig CTQC==OpenSSL", ed_sig_c, ed_sig_o)
check_eq("Ed25519 CTQC->OpenSSL verify", run([OSSL, "ed25519-verify", ed_vk_c, msg_nul, ed_sig_c]), "OK")
check_eq("Ed25519 OpenSSL->CTQC verify", run([CTQC, "ed25519-verify", ed_vk_o, msg_nul, ed_sig_o]), "OK")
check_eq("Ed25519 CTQC->Botan verify", run([BOTAN, "ed25519-verify", ed_vk_c, msg_nul, ed_sig_c]), "OK")
check_eq("Ed25519 tamper rejected by OpenSSL",
         run([OSSL, "ed25519-verify", ed_vk_c, msg_nul, flip_hex_byte(ed_sig_c, 0)]), "REJECT")
passed.append("Ed25519 (CTQC <-> OpenSSL 3.5 <-> Botan 3.12)")

# ----------------------------------------------------------------------------
# F. SHA-3 / SHAKE256 / KMAC256: CTQC <-> OpenSSL 3.5
# ----------------------------------------------------------------------------
for payload in [b"", b"a\x00b\x00c", os.urandom(4099)]:
    ph = payload.hex()
    check_eq("SHA3-256 CTQC==OpenSSL", run([CTQC, "sha3-256", ph]), run([OSSL, "sha3-256", ph]))
    check_eq("SHA3-512 CTQC==OpenSSL", run([CTQC, "sha3-512", ph]), run([OSSL, "sha3-512", ph]))
    for olen in ["32", "64", "200"]:
        check_eq(f"SHAKE256({olen}) CTQC==OpenSSL",
                 run([CTQC, "shake256", ph, olen]), run([OSSL, "shake256", ph, olen]))
    k_hex = os.urandom(32).hex()
    for cust in [b"", b"CTAI-ORACLE\x00v1"]:
        ch = cust.hex()
        for olen in ["32", "64"]:
            check_eq(f"KMAC256({olen}) CTQC==OpenSSL",
                     run([CTQC, "kmac256", k_hex, ph, ch, olen]),
                     run([OSSL, "kmac256", k_hex, ph, ch, olen]))
passed.append("SHA3-256 / SHA3-512 / SHAKE256 / KMAC256 (CTQC <-> OpenSSL 3.5)")

print("=== [oracles-docker] Live Bidirectional Oracle Summary ===")
for item in passed:
    print(f"  [PASS] {item}")
print(f"Total live cross-lineage checks passed: {len(passed)}")
EOF

        python3 "${WORK_TMP}/run_cross_checks.py"

        # ------------------------------------------------------------------
        # 5. Lineage 4: Independent Upstream RustCrypto `slh-dsa` & Offline Suite
        # ------------------------------------------------------------------
        echo "=== [oracles-docker] Lineage 4: Upstream RustCrypto slh-dsa & Offline Independent Vectors ==="
        cd /work
        CARGO_TARGET_DIR=/tmp/ctai-oracle-target \
            cargo test -p ctai-primitives --test kat_sig \
                slhdsa_fast_engine_matches_upstream_slh_dsa_byte_for_byte --release -- --nocapture
        CARGO_TARGET_DIR=/tmp/ctai-oracle-target \
            cargo test -p ctai-verify --test independent_vectors_suite --release -- --nocapture

        echo "[oracles-docker] PASS: All 4 independent lineages verified bit-for-bit."
CONTAINER_SCRIPT
