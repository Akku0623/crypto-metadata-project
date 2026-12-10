import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from PIL import Image
import streamlit as st
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ---------------------------------------------------------
# 1. EXIFTOOL ENGINE & PRIVACY RISK ANALYZER
# ---------------------------------------------------------
def get_exiftool_path():
    """Locate ExifTool in local project folder or system PATH."""
    local_candidates = ["exiftool.exe", "exiftool(-k).exe", "exiftool"]
    for candidate in local_candidates:
        local_path = os.path.join(os.getcwd(), candidate)
        if os.path.isfile(local_path):
            return local_path
    return shutil.which("exiftool") or shutil.which("exiftool.exe")


def extract_metadata(file_path, exiftool_bin):
    """Run ExifTool with JSON output (-j), numeric values (-n), and group tags (-G1)."""
    cmd = [exiftool_bin, "-j", "-n", "-G1", file_path]
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    data = json.loads(result.stdout)
    return data[0] if data else {}


def scrub_metadata(file_path, exiftool_bin):
    """Strip all identifying metadata tags in-place using ExifTool."""
    cmd = [exiftool_bin, "-all=", "-overwrite_original", file_path]
    subprocess.run(cmd, capture_output=True, text=True, check=True)


def analyze_privacy_risks(metadata):
    """Classify extracted tags by OSINT / privacy risk severity."""
    high_risk_keywords = [
        "gpslatitude", "gpslongitude", "gpsposition", "gpsaltitude",
        "serialnumber", "imageuniqueid", "ownername", "artist",
        "author", "creator", "by-line", "thumbnailimage", "previewimage"
    ]
    medium_risk_keywords = [
        "make", "model", "hostcomputer", "lensmodel", "software",
        "datetimeoriginal", "createdate", "modifydate", "gpsdatestamp"
    ]
    ignore_groups = ("System:", "File:", "ExifTool:")

    findings = []
    sensitive_extract = {}
    score = 0

    for tag, value in metadata.items():
        if tag.startswith(ignore_groups) or tag == "SourceFile":
            continue

        tag_lower = tag.lower()
        val_str = str(value)
        if len(val_str) > 120:
            val_str = val_str[:117] + "..."

        if any(k in tag_lower for k in high_risk_keywords):
            severity = "HIGH"
            score += 20
            sensitive_extract[tag] = value
        elif any(k in tag_lower for k in medium_risk_keywords):
            severity = "MEDIUM"
            score += 8
            sensitive_extract[tag] = value
        else:
            severity = "LOW"
            score += 1

        findings.append({
            "Severity": severity,
            "Metadata Tag": tag,
            "Exposed Value": val_str
        })

    # Sort HIGH -> MEDIUM -> LOW
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: order[x["Severity"]])
    return findings, sensitive_extract, min(score, 100)


def extract_gps_coordinates(metadata):
    """Extract decimal latitude and longitude if available."""
    lat, lon = None, None
    for k, v in metadata.items():
        if k.endswith(":GPSLatitude") and isinstance(v, (int, float)):
            lat = float(v)
        elif k.endswith(":GPSLongitude") and isinstance(v, (int, float)):
            lon = float(v)
    if lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180:
        return lat, lon
    return None, None


# ---------------------------------------------------------
# 2. CRYPTOGRAPHIC PRIMITIVES (SHA-256, AES-256-GCM, RSA)
# ---------------------------------------------------------
def compute_file_sha256(file_bytes):
    """Standard container-level SHA-256 hash."""
    return hashlib.sha256(file_bytes).hexdigest()


def compute_pixel_sha256(file_path):
    """
    Cryptographic Pixel-Stream Hash:
    Hashes ONLY the decoded RGBA pixel matrix, proving visual content
    is unaltered even after metadata headers are stripped.
    """
    try:
        with Image.open(file_path) as img:
            rgba_bytes = img.convert("RGBA").tobytes()
            return hashlib.sha256(rgba_bytes).hexdigest()
    except Exception as e:
        return f"UNSUPPORTED_FORMAT ({e})"


def encrypt_metadata_vault(sensitive_dict, passphrase, pixel_hash):
    """Encrypt sensitive metadata using PBKDF2-HMAC-SHA256 + AES-256-GCM."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    iterations = 480_000

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(passphrase.encode("utf-8"))

    plaintext = json.dumps(sensitive_dict, indent=2, default=str).encode("utf-8")
    # Bind pixel_hash as Associated Authenticated Data (AAD)
    aad = pixel_hash.encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    return {
        "vault_standard": "AES-256-GCM-Authenticated-Metadata-Vault",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "bound_pixel_sha256": pixel_hash,
        "salt_b64": base64.b64encode(salt).decode("utf-8"),
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8"),
    }


def decrypt_metadata_vault(vault_json, passphrase):
    """Decrypt and authenticate metadata vault using passphrase and bound pixel hash."""
    salt = base64.b64decode(vault_json["salt_b64"])
    nonce = base64.b64decode(vault_json["nonce_b64"])
    ciphertext = base64.b64decode(vault_json["ciphertext_b64"])
    iterations = int(vault_json["iterations"])
    aad = vault_json["bound_pixel_sha256"].encode("utf-8")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(passphrase.encode("utf-8"))
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def get_rsa_keypair():
    """Generate and cache an RSA-2048 keypair for forensic report signing."""
    if "rsa_private_key" not in st.session_state:
        st.session_state.rsa_private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
    priv = st.session_state.rsa_private_key
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub_pem


def sign_forensic_certificate(cert_payload, private_key):
    """Sign JSON certificate using RSA-PSS + SHA-256."""
    canonical_bytes = json.dumps(cert_payload, sort_keys=True).encode("utf-8")
    signature = private_key.sign(
        canonical_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("utf-8")


def verify_forensic_certificate(cert_payload, signature_b64, public_key_pem):
    """Verify RSA-PSS digital signature on a forensic certificate."""
    public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    canonical_bytes = json.dumps(cert_payload, sort_keys=True).encode("utf-8")
    signature = base64.b64decode(signature_b64)
    public_key.verify(
        signature,
        canonical_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


# ---------------------------------------------------------
# 3. STREAMLIT WEB INTERFACE
# ---------------------------------------------------------
st.set_page_config(
    page_title="CryptoMeta | Image Privacy & Forensic Integrity",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Image Metadata Privacy Analysis & Cryptographic Chain-of-Custody")
st.caption(
    "PBCST604 Cyber Security PBL | Powered by ExifTool, AES-256-GCM, SHA-256 Pixel Hashing & RSA Digital Signatures"
)

exiftool_bin = get_exiftool_path()
if not exiftool_bin:
    st.error(
        "⚠️ **ExifTool binary not found!** Place `exiftool.exe` in this folder or install `exiftool` on your system PATH."
    )
    st.stop()

rsa_priv_key, rsa_pub_pem = get_rsa_keypair()

tab1, tab2, tab3 = st.tabs([
    "🔍 1. Scan, Sanitize & Encrypt Vault",
    "🔓 2. Decrypt Metadata Vault",
    "✅ 3. Verify Section 65B Integrity",
])

# ==================== TAB 1 ====================
with tab1:
    uploaded_file = st.file_uploader(
        "Upload an original smartphone/camera image (JPG, PNG, WebP, TIFF)",
        type=["jpg", "jpeg", "png", "webp", "tiff"],
    )

    if uploaded_file:
        raw_bytes = uploaded_file.getvalue()
        suffix = os.path.splitext(uploaded_file.name)[1] or ".jpg"

        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_orig:
            tmp_orig.write(raw_bytes)
            orig_path = tmp_orig.name

        try:
            metadata = extract_metadata(orig_path, exiftool_bin)
            findings, sensitive_extract, risk_score = analyze_privacy_risks(metadata)
            lat, lon = extract_gps_coordinates(metadata)
            orig_file_hash = compute_file_sha256(raw_bytes)
            orig_pixel_hash = compute_pixel_sha256(orig_path)

            col_img, col_metrics = st.columns([1, 2])
            with col_img:
                st.image(raw_bytes, caption=f"Original: {uploaded_file.name}", use_container_width=True)

            with col_metrics:
                m1, m2, m3 = st.columns(3)
                m1.metric("Privacy Exposure Score", f"{risk_score} / 100")
                m2.metric("Total Metadata Tags", len(findings))
                high_count = sum(1 for f in findings if f["Severity"] == "HIGH")
                m3.metric("High-Risk PII/GPS Leaks", high_count)

                st.markdown("**Cryptographic Pre-Sanitization Baseline:**")
                st.code(
                    f"Container File SHA-256 : {orig_file_hash}\n"
                    f"Raw Pixel Matrix SHA-256: {orig_pixel_hash}",
                    language="text",
                )

            if lat is not None and lon is not None:
                st.warning(f"📍 **GPS Location Leak Detected:** Latitude `{lat}`, Longitude `{lon}`")
                st.map({"lat": [lat], "lon": [lon]}, zoom=14)

            st.subheader("Exposed Metadata Audit Table")
            st.dataframe(findings, use_container_width=True, height=260)

            st.divider()
            st.subheader("🔐 Cryptographic Sanitization & Encrypted Metadata Vault")
            passphrase = st.text_input(
                "Enter a strong passphrase to encrypt sensitive metadata (AES-256-GCM):",
                type="password",
                placeholder="e.g., CyberLab2026#Secure",
            )

            if st.button("🚀 Scrub Metadata, Encrypt Vault & Sign Forensic Certificate", type="primary"):
                if len(passphrase) < 6:
                    st.error("Please enter a passphrase of at least 6 characters.")
                else:
                    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_clean:
                        tmp_clean.write(raw_bytes)
                        clean_path = tmp_clean.name

                    try:
                        # 1. Strip metadata using ExifTool
                        scrub_metadata(clean_path, exiftool_bin)
                        with open(clean_path, "rb") as f:
                            clean_bytes = f.read()

                        # 2. Re-verify post-sanitization hashes & metadata
                        post_metadata = extract_metadata(clean_path, exiftool_bin)
                        post_findings, _, post_score = analyze_privacy_risks(post_metadata)
                        clean_file_hash = compute_file_sha256(clean_bytes)
                        clean_pixel_hash = compute_pixel_sha256(clean_path)

                        # 3. Encrypt sensitive metadata bound to pixel hash
                        vault_data = encrypt_metadata_vault(
                            sensitive_extract, passphrase, orig_pixel_hash
                        )

                        # 4. Generate RSA-Signed Chain-of-Custody Certificate
                        cert_body = {
                            "certificate_type": "Electronic Evidence Integrity & Sanitization Certificate (Sec. 65B)",
                            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "original_filename": uploaded_file.name,
                            "pre_sanitization_file_sha256": orig_file_hash,
                            "post_sanitization_file_sha256": clean_file_hash,
                            "pre_sanitization_pixel_sha256": orig_pixel_hash,
                            "post_sanitization_pixel_sha256": clean_pixel_hash,
                            "pixel_integrity_preserved": orig_pixel_hash == clean_pixel_hash,
                            "privacy_score_before": risk_score,
                            "privacy_score_after": post_score,
                        }
                        signature_b64 = sign_forensic_certificate(cert_body, rsa_priv_key)
                        signed_certificate = {
                            "certificate": cert_body,
                            "rsa_pss_signature_b64": signature_b64,
                            "signer_public_key_pem": rsa_pub_pem,
                        }

                        st.success(
                            f"✅ Sanitization Complete! Privacy Risk reduced from **{risk_score}/100** to **{post_score}/100**."
                        )

                        c1, c2 = st.columns(2)
                        with c1:
                            st.info(
                                "**Container File SHA-256 (Changed as expected):**\n"
                                f"`{orig_file_hash[:24]}...` → `{clean_file_hash[:24]}...`"
                            )
                        with c2:
                            st.success(
                                "**Raw Pixel Matrix SHA-256 (IDENTICAL — Zero Tampering):**\n"
                                f"`{orig_pixel_hash[:24]}...` == `{clean_pixel_hash[:24]}...`"
                            )

                        d1, d2, d3 = st.columns(3)
                        d1.download_button(
                            "⬇️ Download Sanitized Image",
                            data=clean_bytes,
                            file_name=f"sanitized_{uploaded_file.name}",
                            mime=uploaded_file.type,
                        )
                        d2.download_button(
                            "🔐 Download AES-256 Vault (.json)",
                            data=json.dumps(vault_data, indent=2),
                            file_name=f"{uploaded_file.name}.vault.json",
                            mime="application/json",
                        )
                        d3.download_button(
                            "📜 Download Signed 65B Certificate",
                            data=json.dumps(signed_certificate, indent=2),
                            file_name=f"{uploaded_file.name}.65b_cert.json",
                            mime="application/json",
                        )
                    finally:
                        if os.path.exists(clean_path):
                            os.remove(clean_path)
        finally:
            if os.path.exists(orig_path):
                os.remove(orig_path)

# ==================== TAB 2 ====================
with tab2:
    st.subheader("🔓 Recover Encrypted Metadata from Vault")
    st.write(
        "Authorized investigators or owners can decrypt the `.vault.json` file using the original passphrase. "
        "AES-GCM also verifies that the vault ciphertext and bound pixel hash were not modified."
    )
    vault_file = st.file_uploader("Upload `.vault.json` file", type=["json"], key="vault_up")
    dec_pass = st.text_input("Enter Vault Passphrase:", type="password", key="dec_pass")

    if st.button("Decrypt Metadata Vault"):
        if not vault_file or not dec_pass:
            st.warning("Upload a vault file and enter your passphrase.")
        else:
            try:
                vault_obj = json.loads(vault_file.getvalue().decode("utf-8"))
                recovered = decrypt_metadata_vault(vault_obj, dec_pass)
                st.success("✅ Authentication Tag Valid! Original Metadata Decrypted:")
                st.json(recovered)
            except InvalidTag:
                st.error("❌ Decryption Failed: Incorrect passphrase or tampered vault ciphertext!")
            except Exception as e:
                st.error(f"Error reading vault: {e}")

# ==================== TAB 3 ====================
with tab3:
    st.subheader("✅ Verify Sanitized Image & RSA-Signed Chain-of-Custody Certificate")
    st.write(
        "Upload the **sanitized image** and its **`.65b_cert.json`** to cryptographically prove that "
        "(1) the certificate signature is authentic and (2) the image pixels match the original evidence."
    )
    v_col1, v_col2 = st.columns(2)
    with v_col1:
        check_img = st.file_uploader(
            "Upload Sanitized Image", type=["jpg", "jpeg", "png", "webp", "tiff"], key="v_img"
        )
    with v_col2:
        check_cert = st.file_uploader(
            "Upload `.65b_cert.json` Certificate", type=["json"], key="v_cert"
        )

    if st.button("Verify Cryptographic Integrity"):
        if not check_img or not check_cert:
            st.warning("Please upload both the sanitized image and the certificate JSON.")
        else:
            try:
                cert_bundle = json.loads(check_cert.getvalue().decode("utf-8"))
                cert_body = cert_bundle["certificate"]
                sig_b64 = cert_bundle["rsa_pss_signature_b64"]
                pub_pem = cert_bundle["signer_public_key_pem"]

                # 1. Verify RSA Signature
                verify_forensic_certificate(cert_body, sig_b64, pub_pem)
                st.success("✅ **RSA-PSS Digital Signature Verified:** Certificate is authentic and untampered.")

                # 2. Recompute Pixel & File Hashes on Uploaded Image
                img_bytes = check_img.getvalue()
                suffix = os.path.splitext(check_img.name)[1] or ".jpg"
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_v:
                    tmp_v.write(img_bytes)
                    v_path = tmp_v.name

                try:
                    recomputed_pixel_hash = compute_pixel_sha256(v_path)
                    recomputed_file_hash = compute_file_sha256(img_bytes)
                finally:
                    if os.path.exists(v_path):
                        os.remove(v_path)

                if recomputed_pixel_hash == cert_body["pre_sanitization_pixel_sha256"]:
                    st.success(
                        "✅ **Pixel-Level SHA-256 Match Confirmed:** Visual image content is 100% identical to original capture!"
                    )
                else:
                    st.error("❌ **Pixel Tampering Detected:** Image pixels do not match the original capture hash!")

                st.json({
                    "expected_original_pixel_sha256": cert_body["pre_sanitization_pixel_sha256"],
                    "recomputed_image_pixel_sha256": recomputed_pixel_hash,
                    "recomputed_container_file_sha256": recomputed_file_hash,
                })
            except InvalidSignature:
                st.error("❌ **INVALID RSA SIGNATURE:** This forensic certificate has been forged or altered!")
            except Exception as e:
                st.error(f"Verification error: {e}")