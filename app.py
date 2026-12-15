import json
import time
import streamlit as st

from rsa_core import (
    gcd,
    generate_prime,
    generate_rsa_keypair,
    rsa_encrypt_int,
    rsa_decrypt_standard_int,
    rsa_decrypt_crt_int,
    pss_sign,
    pss_verify,
    RSAPublicKey,
    DigitalEvidenceVault,
    SecurityError,
)
from attacks import (
    common_modulus_attack,
    small_exponent_attack,
    wieners_attack,
    generate_wiener_vulnerable_key,
)

# ==============================================================================
# 1. PAGE CONFIG & CUSTOM ROYAL INDIGO / CYAN-GOLD THEME
# ==============================================================================
st.set_page_config(
    page_title="The RSA Heist — Digital Evidence Vault",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Playfair+Display:wght@700;800&display=swap');

    /* Main Canvas Background */
    .stApp {
        background: radial-gradient(circle at 78% 22%, rgba(56, 189, 248, 0.14) 0%, rgba(15, 23, 42, 0.96) 42%, #060913 100%);
        color: #F1F5F9;
        font-family: 'Inter', sans-serif;
    }

    /* Hide default Streamlit header/footer */
    header[data-testid="stHeader"] { background: transparent; }
    #MainMenu, footer { visibility: hidden; }
    .block-container { padding-top: 1.5rem; max-width: 1200px; }

    /* Top Brand Bar */
    .brand-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 0.6rem 0 1.2rem 0;
        border-bottom: 1px solid rgba(56, 189, 248, 0.15);
        margin-bottom: 1.2rem;
    }
    .brand-logo {
        display: flex;
        align-items: center;
        gap: 10px;
        font-weight: 700;
        font-size: 1.15rem;
        color: #F8FAFC;
    }
    .brand-icon {
        background: rgba(56, 189, 248, 0.15);
        border: 1px solid rgba(56, 189, 248, 0.45);
        color: #38BDF8;
        padding: 5px 9px;
        border-radius: 8px;
        font-size: 1rem;
    }
    .brand-tag {
        font-size: 0.78rem;
        color: #94A3B8;
        background: rgba(30, 41, 59, 0.7);
        border: 1px solid rgba(148, 163, 184, 0.2);
        padding: 4px 12px;
        border-radius: 999px;
    }

    /* Navigation Radio Styled as Clean Top Pills */
    div[data-testid="stRadio"] > div {
        display: flex;
        justify-content: center;
        gap: 0.6rem;
        background: rgba(15, 23, 42, 0.75);
        border: 1px solid rgba(56, 189, 248, 0.2);
        padding: 6px 10px;
        border-radius: 999px;
        margin-bottom: 1.5rem;
    }
    div[data-testid="stRadio"] label {
        background: transparent !important;
        padding: 6px 16px !important;
        border-radius: 999px !important;
        color: #CBD5E1 !important;
        font-weight: 500 !important;
        transition: all 0.2s ease;
    }
    div[data-testid="stRadio"] label:has(input:checked) {
        background: linear-gradient(135deg, #0284C7, #38BDF8) !important;
        color: #060913 !important;
        font-weight: 700 !important;
    }

    /* Hero Section Typography */
    .kicker {
        color: #38BDF8;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.16em;
        text-transform: uppercase;
        margin-bottom: 0.6rem;
    }
    .hero-heading {
        font-family: 'Playfair Display', Georgia, serif;
        font-size: 3.4rem;
        font-weight: 800;
        line-height: 1.1;
        color: #F8FAFC;
        margin-bottom: 0.8rem;
    }
    .hero-heading span {
        background: linear-gradient(90deg, #38BDF8, #818CF8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .hero-tagline {
        font-size: 1.2rem;
        font-weight: 600;
        color: #E2E8F0;
        margin-bottom: 0.6rem;
    }
    .hero-desc {
        color: #94A3B8;
        font-size: 0.98rem;
        line-height: 1.6;
        max-width: 480px;
        margin-bottom: 1.4rem;
    }

    /* Feature Strip Cards (3 Columns) */
    .feature-card {
        background: rgba(15, 23, 42, 0.68);
        border: 1px solid rgba(56, 189, 248, 0.2);
        border-radius: 14px;
        padding: 1.1rem 1.2rem;
        display: flex;
        align-items: center;
        gap: 14px;
        height: 100%;
    }
    .feature-icon {
        width: 42px;
        height: 42px;
        border-radius: 10px;
        background: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.35);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.2rem;
        flex-shrink: 0;
    }
    .feature-title {
        font-weight: 700;
        font-size: 0.96rem;
        color: #F8FAFC;
    }
    .feature-sub {
        font-size: 0.82rem;
        color: #94A3B8;
        margin-top: 2px;
    }

    /* Suite Module Cards (4 Columns) */
    .section-title {
        font-family: 'Playfair Display', Georgia, serif;
        font-size: 1.85rem;
        font-weight: 700;
        color: #F8FAFC;
        margin-top: 2.2rem;
        margin-bottom: 0.2rem;
    }
    .section-sub {
        color: #94A3B8;
        font-size: 0.92rem;
        margin-bottom: 1.2rem;
    }
    .module-card {
        background: linear-gradient(180deg, rgba(15, 23, 42, 0.85) 0%, rgba(10, 15, 28, 0.95) 100%);
        border: 1px solid rgba(129, 140, 248, 0.22);
        border-radius: 14px;
        padding: 1.25rem;
        height: 100%;
    }
    .module-num {
        color: #F59E0B;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.12em;
        text-transform: uppercase;
    }
    .module-name {
        font-size: 1.08rem;
        font-weight: 700;
        color: #F8FAFC;
        margin: 0.35rem 0 0.45rem 0;
    }
    .module-desc {
        color: #94A3B8;
        font-size: 0.84rem;
        line-height: 1.5;
    }

    /* Buttons & Metrics */
    .stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #38BDF8 0%, #6366F1 100%);
        color: #060913;
        font-weight: 700;
        border: none;
        border-radius: 10px;
        padding: 0.55rem 1.2rem;
    }
    .stButton > button[kind="secondary"] {
        background: rgba(15, 23, 42, 0.85);
        color: #E2E8F0;
        border: 1px solid rgba(56, 189, 248, 0.35);
        border-radius: 10px;
    }
    div[data-testid="stMetric"] {
        background: rgba(15, 23, 42, 0.8);
        border: 1px solid rgba(56, 189, 248, 0.25);
        border-radius: 12px;
        padding: 12px 16px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# 2. INITIALIZE RSA KEYS & NAVIGATION CALLBACK IN SESSION STATE
# ==============================================================================
if "keys" not in st.session_state:
    with st.spinner("Initializing 1024-bit RSA Keypairs (Miller-Rabin + Extended GCD)..."):
        j_pub, j_priv = generate_rsa_keypair(1024)
        i_pub, i_priv = generate_rsa_keypair(1024)
        st.session_state["keys"] = (j_pub, j_priv, i_pub, i_priv)
        st.session_state["key_bits"] = 1024

if "nav_page" not in st.session_state:
    st.session_state["nav_page"] = "Home"

def go_to(page_name: str):
    st.session_state["nav_page"] = page_name

j_pub, j_priv, i_pub, i_priv = st.session_state["keys"]

# ==============================================================================
# 3. TOP NAVIGATION HEADER
# ==============================================================================
st.markdown(
    f"""
    <div class="brand-bar">
        <div class="brand-logo">
            <span class="brand-icon">🛡️</span>
            <span>The RSA Heist</span>
        </div>
        <div class="brand-tag">Pure-Python Engine • Active Key: {st.session_state['key_bits']}-bit</div>
    </div>
    """,
    unsafe_allow_html=True,
)

nav = st.radio(
    "Navigation",
    ["Home", "Vault", "RSA Lab", "Signatures", "Attacks", "About"],
    horizontal=True,
    label_visibility="collapsed",
    key="nav_page",
)

# ==============================================================================
# PAGE 1: HOME (ROYAL CYAN & GOLD PALETTE)
# ==============================================================================
if nav == "Home":
    hero_left, hero_right = st.columns([1.25, 1], gap="large")

    with hero_left:
        st.markdown('<div class="kicker">CRYPTOGRAPHY • DIGITAL FORENSICS</div>', unsafe_allow_html=True)
        st.markdown('<div class="hero-heading">The <span>RSA Heist</span></div>', unsafe_allow_html=True)
        st.markdown('<div class="hero-tagline">Protect. Verify. Investigate.</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="hero-desc">Build your Digital Evidence Vault and explore the mathematical power — '
            'and real-world vulnerabilities — of RSA from first principles.</div>',
            unsafe_allow_html=True,
        )

        btn_c1, btn_c2, _ = st.columns([1, 1, 1.2])
        with btn_c1:
            st.button(
                "Start Exploring →",
                type="primary",
                use_container_width=True,
                on_click=go_to,
                args=("Vault",),
            )
        with btn_c2:
            st.button(
                "📖 Learn More",
                type="secondary",
                use_container_width=True,
                on_click=go_to,
                args=("About",),
            )

    with hero_right:
        st.markdown(
            """
            <div style="display:flex; justify-content:center; align-items:center; padding-top:0.5rem;">
            <svg width="340" height="270" viewBox="0 0 340 270" fill="none" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <radialGradient id="glow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.35"/>
                  <stop offset="100%" stop-color="#060913" stop-opacity="0"/>
                </radialGradient>
                <linearGradient id="padlockBody" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stop-color="#1E293B"/>
                  <stop offset="100%" stop-color="#0F172A"/>
                </linearGradient>
                <linearGradient id="accentGrad" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stop-color="#38BDF8"/>
                  <stop offset="100%" stop-color="#818CF8"/>
                </linearGradient>
              </defs>
              <circle cx="185" cy="140" r="120" fill="url(#glow)"/>
              <ellipse cx="185" cy="232" rx="95" ry="16" fill="#0F172A" stroke="#38BDF8" stroke-opacity="0.45" stroke-width="1.5"/>
              <ellipse cx="185" cy="226" rx="70" ry="10" fill="#1E293B" stroke="#818CF8" stroke-opacity="0.5"/>
              <rect x="95" y="36" width="118" height="156" rx="12" fill="#F8FAFC" stroke="#38BDF8" stroke-width="2"/>
              <rect x="112" y="58" width="46" height="8" rx="4" fill="#38BDF8"/>
              <rect x="112" y="76" width="82" height="7" rx="3.5" fill="#94A3B8"/>
              <rect x="112" y="92" width="74" height="7" rx="3.5" fill="#CBD5E1"/>
              <rect x="112" y="108" width="80" height="7" rx="3.5" fill="#94A3B8"/>
              <rect x="112" y="124" width="62" height="7" rx="3.5" fill="#CBD5E1"/>
              <rect x="112" y="140" width="76" height="7" rx="3.5" fill="#94A3B8"/>
              <path d="M188 122V96C188 77.2 203.2 62 222 62C240.8 62 256 77.2 256 96V122" stroke="#94A3B8" stroke-width="13" stroke-linecap="round"/>
              <rect x="172" y="118" width="100" height="88" rx="16" fill="url(#padlockBody)" stroke="url(#accentGrad)" stroke-width="2.5"/>
              <circle cx="222" cy="153" r="10" fill="#F59E0B"/>
              <path d="M217 158L215 178H229L227 158H217Z" fill="#F59E0B"/>
            </svg>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # 3 Feature Highlight Cards
    f1, f2, f3 = st.columns(3, gap="medium")
    with f1:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🛡️</div>
                <div>
                    <div class="feature-title">Secure Your Evidence</div>
                    <div class="feature-sub">Hybrid Stream + RSA-OAEP Vault</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with f2:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">⚡</div>
                <div>
                    <div class="feature-title">Explore RSA Techniques</div>
                    <div class="feature-sub">KeyGen, CRT Speedup & Benchmarks</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with f3:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">📊</div>
                <div>
                    <div class="feature-title">Investigate Its Weaknesses</div>
                    <div class="feature-sub">Common Modulus, Small e & Wiener</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Complete Cryptographic Suite Section (4 Module Cards)
    st.markdown('<div class="section-title">Complete Cryptographic Suite</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-sub">Every mathematical primitive built from first principles using pure Python.</div>', unsafe_allow_html=True)

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    modules = [
        ("MODULE 01", "Evidence Vault", "Encrypt text or uploaded files into signed, tamper-proof digital packages."),
        ("MODULE 02", "RSA Lab & CRT", "Generate primes via Miller-Rabin and benchmark Garner's CRT decryption."),
        ("MODULE 03", "Digital Signatures", "Sign evidence with SHA-256 + RSA-PSS and detect single-bit modifications."),
        ("MODULE 04", "Attack Lab", "Exploit weak RSA setups step-by-step and verify mathematical mitigations."),
    ]
    for col, (num, title, desc) in zip([m1, m2, m3, m4], modules):
        with col:
            st.markdown(
                f"""
                <div class="module-card">
                    <div class="module-num">{num}</div>
                    <div class="module-name">{title}</div>
                    <div class="module-desc">{desc}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

# ==============================================================================
# PAGE 2: VAULT (ENCRYPT / SIGN & VERIFY / DECRYPT TEXT OR UPLOADED FILES)
# ==============================================================================
elif nav == "Vault":
    st.markdown('<div class="section-title" style="margin-top:0;">🔐 Digital Evidence Vault</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-sub">Seal evidence with RSA-OAEP + HMAC-SHA256 + RSA-PSS, then verify and decrypt.</div>', unsafe_allow_html=True)

    col_send, col_recv = st.columns(2, gap="large")

    with col_send:
        st.subheader("📤 Journalist — Seal & Sign")
        mode = st.radio("Evidence Input:", ["Write Secret Text", "Upload Evidence File"], horizontal=True, key="v_mode")
        evidence_bytes = b""
        filename = "classified_evidence.txt"

        if mode == "Write Secret Text":
            txt = st.text_area("Sensitive Evidence:", "Whistleblower dossier: Unauthorized transfer logged at 02:14 UTC.", height=130)
            filename = st.text_input("Filename:", "classified_evidence.txt")
            evidence_bytes = txt.encode("utf-8")
        else:
            up = st.file_uploader("Upload any file (TXT, PDF, PNG, CSV, ZIP...)")
            if up is not None:
                evidence_bytes = up.read()
                filename = up.name
                st.caption(f"Loaded **{filename}** ({len(evidence_bytes):,} bytes)")

        if st.button("🔒 Encrypt & Sign into Vault", type="primary", use_container_width=True) and evidence_bytes:
            pkg = DigitalEvidenceVault.seal_evidence(evidence_bytes, filename, j_priv, i_pub)
            st.session_state["sealed_pkg"] = json.dumps(pkg, indent=2)
            st.success(f"Sealed '{filename}' ({len(evidence_bytes):,} bytes)!")

        if "sealed_pkg" in st.session_state:
            st.caption("Sealed Vault Package (edit any character below to test tamper detection):")
            st.text_area("Sealed JSON", key="sealed_pkg", height=210, label_visibility="collapsed")
            st.download_button(
                "⬇️ Download Sealed Package (.json)",
                data=st.session_state["sealed_pkg"],
                file_name=f"{filename}.vault.json",
                mime="application/json",
                use_container_width=True,
            )

    with col_recv:
        st.subheader("📥 Investigator — Verify & Decrypt")
        use_crt = st.toggle("Use CRT Decryption Acceleration (Garner's Formula)", value=True)

        if st.button("🔓 Verify Signature & Decrypt", type="primary", use_container_width=True):
            if "sealed_pkg" not in st.session_state:
                st.warning("Seal an evidence package on the left first.")
            else:
                try:
                    pkg_dict = json.loads(st.session_state["sealed_pkg"])
                    t0 = time.perf_counter()
                    recovered = DigitalEvidenceVault.open_evidence(pkg_dict, i_priv, j_pub, use_crt=use_crt)
                    ms = (time.perf_counter() - t0) * 1000

                    c1, c2, c3 = st.columns(3)
                    c1.metric("PSS Signature", "VALID ✅")
                    c2.metric("HMAC Integrity", "INTACT ✅")
                    c3.metric("Decrypt Time", f"{ms:.2f} ms")

                    try:
                        st.code(recovered.decode("utf-8"), language="text")
                    except UnicodeDecodeError:
                        st.info(f"Binary file decrypted ({len(recovered):,} bytes).")

                    st.download_button(
                        f"⬇️ Download Decrypted '{pkg_dict['filename']}'",
                        data=recovered,
                        file_name=f"decrypted_{pkg_dict['filename']}",
                        use_container_width=True,
                    )
                except (SecurityError, json.JSONDecodeError, KeyError, ValueError) as err:
                    st.error(f"🚨 VAULT ALERT: {err}")

# ==============================================================================
# PAGE 3: RSA LAB & CRT BENCHMARK
# ==============================================================================
elif nav == "RSA Lab":
    st.markdown('<div class="section-title" style="margin-top:0;">⚡ RSA KeyGen & CRT Speed Lab</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-sub">Generate fresh RSA parameters and benchmark Chinese Remainder Theorem decryption.</div>', unsafe_allow_html=True)

    k_col1, k_col2 = st.columns([1, 2])
    with k_col1:
        bits = st.selectbox("Select Modulus Size (bits):", [512, 1024, 2048], index=1)
        if st.button("🔄 Generate Fresh Keypairs", type="primary", use_container_width=True):
            with st.spinner(f"Generating {bits}-bit primes..."):
                jp, jpr = generate_rsa_keypair(bits)
                ip, ipr = generate_rsa_keypair(bits)
                st.session_state["keys"] = (jp, jpr, ip, ipr)
                st.session_state["key_bits"] = bits
                st.rerun()

    with k_col2:
        st.text_area("Investigator Public Modulus n:", str(i_pub.n), height=95, disabled=True)
        st.caption(f"Public e = {i_pub.e} | CRT dp bit-length = {i_priv.dp.bit_length()} | CRT dq bit-length = {i_priv.dq.bit_length()}")

    st.divider()
    trials = st.slider("Benchmark Trials (Number of Ciphertexts):", 10, 80, 30, step=10)
    if st.button("🚀 Compare Standard RSA vs. CRT Decryption", type="primary"):
        cts = [rsa_encrypt_int(987654 + i * 3313, i_pub) for i in range(trials)]
        t0 = time.perf_counter()
        res_std = [rsa_decrypt_standard_int(c, i_priv) for c in cts]
        std_ms = (time.perf_counter() - t0) * 1000

        t1 = time.perf_counter()
        res_crt = [rsa_decrypt_crt_int(c, i_priv) for c in cts]
        crt_ms = (time.perf_counter() - t1) * 1000

        assert res_std == res_crt
        m1, m2, m3 = st.columns(3)
        m1.metric("Standard Decryption", f"{std_ms:.2f} ms")
        m2.metric("CRT Decryption", f"{crt_ms:.2f} ms")
        m3.metric("CRT Speedup", f"{(std_ms / crt_ms):.2f}x")
        st.bar_chart({"Standard RSA (ms)": std_ms, "CRT Garner (ms)": crt_ms})

# ==============================================================================
# PAGE 4: DIGITAL SIGNATURES (RSA-PSS)
# ==============================================================================
elif nav == "Signatures":
    st.markdown('<div class="section-title" style="margin-top:0;">✍️ Digital Signatures (RSASSA-PSS)</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-sub">Verify sender authenticity and test how modifying a single character invalidates the signature.</div>', unsafe_allow_html=True)

    msg_to_sign = st.text_area("Document to Sign:", "Official Statement: Cybercrime evidence hash verified by Journalist.", height=100)
    if st.button("🖋️ Sign with Journalist Private Key", type="primary"):
        sig = pss_sign(msg_to_sign.encode("utf-8"), j_priv)
        st.session_state["demo_sig"] = sig.hex()
        st.session_state["signed_orig"] = msg_to_sign

    if "demo_sig" in st.session_state:
        st.text_area("Generated RSA-PSS Signature (Hex):", st.session_state["demo_sig"], height=100, disabled=True)
        verify_text = st.text_input("Message to Verify (try altering 1 character to test tamper detection):", value=st.session_state["signed_orig"])
        if st.button("✅ Verify Signature with Journalist Public Key"):
            is_valid = pss_verify(verify_text.encode("utf-8"), bytes.fromhex(st.session_state["demo_sig"]), j_pub)
            if is_valid:
                st.success("SIGNATURE VALID: Message is authentic and unmodified.")
            else:
                st.error("SIGNATURE INVALID: Message was tampered with or key does not match!")

# ==============================================================================
# PAGE 5: ATTACKS LAB (3 CHALLENGES)
# ==============================================================================
elif nav == "Attacks":
    st.markdown('<div class="section-title" style="margin-top:0;">💀 The RSA Heist: Vulnerability & Attack Lab</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-sub">Interactive demonstrations of misconfigured RSA keys and how to mitigate them.</div>', unsafe_allow_html=True)

    challenge = st.selectbox(
        "Choose Attack Challenge:",
        [
            "Challenge 1 — Common Modulus Attack",
            "Challenge 2 — Small Public Exponent Attack (e = 3, Unpadded)",
            "Challenge 3 — Wiener's Attack (Small Private Exponent d)",
        ],
    )

    if challenge.startswith("Challenge 1"):
        secret = st.text_input("Secret Plaintext Encrypted Under Shared n:", "TOP_SECRET_EVIDENCE_01")
        if st.button("⚔️ Run Common Modulus Attack", type="primary"):
            p, q = generate_prime(256), generate_prime(256)
            n = p * q
            e1, e2 = 17, 65537
            m = int.from_bytes(secret.encode("utf-8"), "big")
            c1 = rsa_encrypt_int(m, RSAPublicKey(n=n, e=e1))
            c2 = rsa_encrypt_int(m, RSAPublicKey(n=n, e=e2))
            rec = common_modulus_attack(c1, c2, e1, e2, n)
            rec_txt = rec.to_bytes((rec.bit_length() + 7) // 8, "big").decode("utf-8")
            st.success(f"Recovered Plaintext without Private Key: **{rec_txt}**")

    elif challenge.startswith("Challenge 2"):
        pin = st.text_input("Short Unpadded Secret (m^3 < n):", "PIN: 774129")
        if st.button("⚔️ Run Integer Cube Root Attack", type="primary"):
            while True:
                p, q = generate_prime(512), generate_prime(512)
                if gcd(3, (p - 1) * (q - 1)) == 1:
                    break
            n = p * q
            m = int.from_bytes(pin.encode("utf-8"), "big")
            c = rsa_encrypt_int(m, RSAPublicKey(n=n, e=3))
            rec = small_exponent_attack(c, 3)
            rec_txt = rec.to_bytes((rec.bit_length() + 7) // 8, "big").decode("utf-8")
            st.success(f"Recovered Plaintext via Cube Root: **{rec_txt}**")

    else:
        if st.button("⚔️ Run Wiener's Continued Fraction Attack", type="primary"):
            with st.spinner("Generating vulnerable keypair & computing convergents..."):
                w_pub, w_priv = generate_wiener_vulnerable_key(bits=512)
                rec_d, rec_p, rec_q = wieners_attack(w_pub.e, w_pub.n)
            c1, c2 = st.columns(2)
            c1.metric("Actual Private d", str(w_priv.d))
            c2.metric("Recovered Private d", str(rec_d))
            st.success(f"Modulus Factored Successfully! p * q == n: {rec_p * rec_q == w_pub.n}")

# ==============================================================================
# PAGE 6: ABOUT
# ==============================================================================
else:
    st.markdown('<div class="section-title" style="margin-top:0;">📖 About The RSA Heist</div>', unsafe_allow_html=True)
    st.markdown(
        """
        **The RSA Heist: Digital Evidence Vault** is a Number Theory & Cryptography project built from scratch in pure Python:
        - **Core Math:** Euclidean GCD, Extended Euclidean Algorithm, Modular Inverse, Square-and-Multiply Exponentiation, and Miller-Rabin Primality Testing.
        - **Security Architecture:** Hybrid encryption pairing a SHA-256 stream cipher + HMAC-SHA256 with **RFC 8017 RSAES-OAEP** key wrapping and **RSASSA-PSS** digital signatures.
        - **Performance:** Chinese Remainder Theorem (Garner's formula) accelerating RSA decryption by ~3.5x.
        - **Responsible Use:** All attack modules operate strictly on locally generated educational keys.
        """
    )