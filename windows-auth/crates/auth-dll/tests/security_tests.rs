use std::fs;
use std::path::PathBuf;
use winscardauth::lsa::cert::{validate_certificate_and_extract_username, validate_local_username};
use winscardauth::lsa::smartcard::verify_challenge_signature;

#[test]
fn username_sanitization_rejects_dangerous_names() {
    assert!(validate_local_username("alice").is_ok());
    assert!(validate_local_username("bob_01").is_ok());
    assert!(validate_local_username("").is_err());
    assert!(validate_local_username(".").is_err());
    assert!(validate_local_username("..").is_err());
    assert!(validate_local_username("DOMAIN\\alice").is_err());
    assert!(validate_local_username("alice@domain.local").is_err());
    assert!(validate_local_username("../Administrator").is_err());
    assert!(validate_local_username("alice\0bob").is_err());
}

#[test]
fn cryptoapi_fixture_security_checks() {
    let Ok(dir) = std::env::var("WINSCARDAUTH_TEST_FIXTURES") else {
        eprintln!("Skipping CryptoAPI fixture tests (WINSCARDAUTH_TEST_FIXTURES not set)");
        return;
    };
    let dir = PathBuf::from(dir);

    let ca_der = fs::read(dir.join("ca.der")).expect("read ca.der");
    let wrong_ca_der = fs::read(dir.join("wrong-ca.der")).expect("read wrong-ca.der");
    let valid_cert = fs::read(dir.join("valid-limit-exceeded.der")).expect("read valid-limit-exceeded.der");
    let expired_cert = fs::read(dir.join("expired.der")).expect("read expired.der");
    let no_eku_cert = fs::read(dir.join("no-eku.der")).expect("read no-eku.der");
    let challenge = fs::read(dir.join("challenge.bin")).expect("read challenge.bin");
    let valid_sig = fs::read(dir.join("challenge.sig")).expect("read challenge.sig");

    // 1. Valid cert signed by pinned CA with 1.3.9999.2.17='true' must PASS and extract 'alice'
    let user = validate_certificate_and_extract_username(&valid_cert, &ca_der)
        .expect("valid cert with DesktopsLimitExceeded=true should pass");
    assert_eq!(user, "alice");

    // 2. Wrong pinned CA must REJECT
    let err_wrong_ca = validate_certificate_and_extract_username(&valid_cert, &wrong_ca_der)
        .expect_err("cert signed by different CA must be rejected");
    eprintln!("Wrong CA rejection: {err_wrong_ca}");

    // 3. Expired cert signed by pinned CA must REJECT
    let err_expired = validate_certificate_and_extract_username(&expired_cert, &ca_der)
        .expect_err("expired cert must be rejected");
    eprintln!("Expired cert rejection: {err_expired}");

    // 4. Cert missing Smartcard Logon EKU must REJECT
    let err_no_eku = validate_certificate_and_extract_username(&no_eku_cert, &ca_der)
        .expect_err("cert without 1.3.6.1.4.1.311.20.2.2 EKU must be rejected");
    eprintln!("No EKU rejection: {err_no_eku}");

    // 5. Challenge-response signature verification (CryptoAPI CAPI little-endian RSA signature)
    verify_challenge_signature(&valid_cert, &challenge, &valid_sig)
        .expect("valid challenge signature should verify");

    let mut bad_sig = valid_sig.clone();
    bad_sig[0] ^= 0x55;
    let err_sig = verify_challenge_signature(&valid_cert, &challenge, &bad_sig)
        .expect_err("tampered signature must fail");
    eprintln!("Tampered signature rejection: {err_sig}");

    let mut bad_challenge = challenge.clone();
    bad_challenge[0] ^= 0xAA;
    let err_chal = verify_challenge_signature(&valid_cert, &bad_challenge, &valid_sig)
        .expect_err("tampered challenge must fail");
    eprintln!("Tampered challenge rejection: {err_chal}");
}
