use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::Sha512;
use zeroize::Zeroizing;

const SHARE_BLOB_VERSION_V2: u8 = 0x02;
const SHARE_BLOB_AAD_V2: &[u8] = b"indidus-link-share-v2";
const PIN_PBKDF2_ITERATIONS: u32 = 600_000;

/// Decrypts a v2 AAD-bound link-share payload (`0x02 || nonce(12) || ciphertext+tag`).
///
/// Matches `share_api::derive_key_from_pin` and `web/share-viewer.html`: when a PIN is provided,
/// derives the 32-byte AES-256-GCM key via `PBKDF2-HMAC-SHA512` (600,000 iterations) using
/// the 32-byte share key as key material and the UTF-8 PIN bytes as salt.
pub fn decrypt_share_v2_bytes(
    bytes: &[u8],
    key_hex: &str,
    pin: Option<&str>,
) -> Result<Vec<u8>, String> {
    let key_bytes =
        Zeroizing::new(hex::decode(key_hex).map_err(|_| "Invalid key hex".to_string())?);
    if key_bytes.len() != 32 {
        return Err(format!(
            "Invalid key length: expected 32 bytes, got {}",
            key_bytes.len()
        ));
    }

    let derived_key = if let Some(pin_str) = pin {
        if pin_str.len() < 4 || pin_str.len() > 8 {
            return Err("PIN must be 4-8 digits".to_string());
        }
        let mut out = Zeroizing::new([0u8; 32]);
        pbkdf2::<Hmac<Sha512>>(
            key_bytes.as_slice(),
            pin_str.as_bytes(),
            PIN_PBKDF2_ITERATIONS,
            &mut *out,
        )
        .map_err(|_| "PIN derivation failed".to_string())?;
        Zeroizing::new(out.to_vec())
    } else {
        key_bytes
    };

    let cipher = Aes256Gcm::new_from_slice(&derived_key)
        .map_err(|_| "Invalid decryption key length".to_string())?;

    // Format: version (1) || nonce (12) || ciphertext+tag (>=16)
    if bytes.len() < 1 + 12 + 16 {
        return Err("Invalid payload".to_string());
    }
    if bytes[0] != SHARE_BLOB_VERSION_V2 {
        return Err(format!("Unsupported share envelope version: {}", bytes[0]));
    }
    let (nonce_bytes, ciphertext) = bytes[1..].split_at(12);
    let nonce = Nonce::try_from(nonce_bytes).map_err(|_| "Invalid nonce length".to_string())?;

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: SHARE_BLOB_AAD_V2,
            },
        )
        .map_err(|_| "Decryption failed".to_string())
}
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, RequestMode, Response};

#[wasm_bindgen]
pub async fn download_and_decrypt(
    url: &str,
    key_hex: &str,
    pin: Option<String>,
) -> Result<(), JsValue> {
    // 1. Download encrypted blob
    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_mode(RequestMode::Cors);

    let request = Request::new_with_str_and_init(url, &opts)?;
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("No window found"))?;
    let resp_value = JsFuture::from(window.fetch_with_request(&request)).await?;
    let resp: Response = resp_value
        .dyn_into()
        .map_err(|_| JsValue::from_str("Failed to cast to Response"))?;

    if !resp.ok() {
        return Err(JsValue::from_str("Failed to download share"));
    }

    let array_buffer_value = JsFuture::from(resp.array_buffer()?).await?;
    let bytes = js_sys::Uint8Array::new(&array_buffer_value).to_vec();

    // 2. Decrypt v2 envelope
    let decrypted = decrypt_share_v2_bytes(&bytes, key_hex, pin.as_deref())
        .map_err(|e| JsValue::from_str(&e))?;

    // 3. Trigger Download
    trigger_download(&decrypted, "decrypted_share")?;

    // 4. Acknowledge (Burn-after-reading as per PRD 10.3)
    let ack_url = format!("{}/acknowledge", url);
    let ack_opts = RequestInit::new();
    ack_opts.set_method("POST");
    ack_opts.set_mode(RequestMode::Cors);

    let ack_request = Request::new_with_str_and_init(&ack_url, &ack_opts)?;
    // We don't necessarily need to await this if we want to be fast,
    // but the PRD says "confirm confirmation".
    let _ = JsFuture::from(window.fetch_with_request(&ack_request)).await;

    Ok(())
}

fn trigger_download(data: &[u8], filename: &str) -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("No window found"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("No document found"))?;

    let blob_parts = js_sys::Array::new();
    blob_parts.push(&js_sys::Uint8Array::from(data));

    let blob = web_sys::Blob::new_with_u8_array_sequence(&blob_parts)?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)?;

    let a = document
        .create_element("a")?
        .dyn_into::<web_sys::HtmlElement>()?;
    a.set_attribute("href", &url)?;
    a.set_attribute("download", filename)?;
    a.click();

    // We should probably delay revocation or use a different mechanism,
    // but for simple cases this might work if click() is synchronous.
    // However, it's safer to revoke later.
    // web_sys::Url::revoke_object_url(&url)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decrypt_share_v2_envelope_and_pin() {
        let key_bytes = [0x42u8; 32];
        let key_hex = hex::encode(key_bytes);
        let nonce_bytes = [0x11u8; 12];
        let plaintext = b"secret pq share payload";

        // Test unpinned v2 envelope
        let cipher = Aes256Gcm::new_from_slice(&key_bytes).unwrap();
        let nonce = Nonce::try_from(&nonce_bytes[..]).unwrap();
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: SHARE_BLOB_AAD_V2,
                },
            )
            .unwrap();
        let mut blob = Vec::with_capacity(1 + 12 + ciphertext.len());
        blob.push(SHARE_BLOB_VERSION_V2);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let recovered = decrypt_share_v2_bytes(&blob, &key_hex, None).unwrap();
        assert_eq!(recovered, plaintext);

        // Version 0x01 or wrong AAD must fail
        blob[0] = 0x01;
        assert!(decrypt_share_v2_bytes(&blob, &key_hex, None).is_err());

        // Test PIN-derived PBKDF2-HMAC-SHA512 (600,000 iter) matching share_api::derive_key_from_pin
        let pin = "1234";
        let mut pin_key = [0u8; 32];
        pbkdf2::<Hmac<Sha512>>(
            &key_bytes,
            pin.as_bytes(),
            PIN_PBKDF2_ITERATIONS,
            &mut pin_key,
        )
        .unwrap();
        let pin_cipher = Aes256Gcm::new_from_slice(&pin_key).unwrap();
        let pin_ct = pin_cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: SHARE_BLOB_AAD_V2,
                },
            )
            .unwrap();
        let mut pin_blob = vec![SHARE_BLOB_VERSION_V2];
        pin_blob.extend_from_slice(&nonce_bytes);
        pin_blob.extend_from_slice(&pin_ct);

        assert_eq!(
            decrypt_share_v2_bytes(&pin_blob, &key_hex, Some(pin)).unwrap(),
            plaintext
        );
        assert!(decrypt_share_v2_bytes(&pin_blob, &key_hex, Some("9999")).is_err());
        assert!(decrypt_share_v2_bytes(&pin_blob, &key_hex, Some("12")).is_err());
    }
}
