#![no_main]

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use libfuzzer_sys::fuzz_target;
use majik_legacy_gcm_stream::Aes256GcmStreamDecryptor;

const KEY: [u8; 32] = [0x5a; 32];
const NONCE: [u8; 12] = [0xa6; 12];
const MAX_FUZZ_CHUNK: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // The prefix controls chunk boundaries and whether a ciphertext/tag byte
    // is changed. The remainder is arbitrary plaintext supplied by libFuzzer.
    let remaining = &data[1..];
    let schedule_len = remaining.len().min(32);
    let (schedule, plaintext) = if schedule_len == 0 {
        (&data[..1], remaining)
    } else {
        (&remaining[..schedule_len], &remaining[schedule_len..])
    };

    let reference = Aes256Gcm::new_from_slice(&KEY).expect("valid fixed test key");
    let mut ciphertext = reference
        .encrypt(Nonce::from_slice(&NONCE), plaintext)
        .expect("reference AES-GCM encryption succeeds");

    let corrupt = data[0] & 1 == 1;
    if corrupt && !ciphertext.is_empty() {
        let position = usize::from(data[0]) % ciphertext.len();
        ciphertext[position] ^= 1;
    }

    let Ok(mut decryptor) = Aes256GcmStreamDecryptor::new(&KEY, &NONCE) else {
        panic!("fixed AES-256 key and 96-bit nonce must be accepted");
    };

    let mut recovered = Vec::with_capacity(plaintext.len());
    let mut offset = 0usize;
    let mut schedule_index = 0usize;

    while offset < ciphertext.len() {
        let requested = 1
            + usize::from(schedule[schedule_index % schedule.len()]) % MAX_FUZZ_CHUNK;
        let end = (offset + requested).min(ciphertext.len());
        let input = &ciphertext[offset..end];
        let mut output = vec![0u8; input.len() + 16];
        match decryptor.update_into(input, &mut output) {
            Ok(written) => {
                assert!(written <= output.len());
                recovered.extend_from_slice(&output[..written]);
            }
            Err(error) => {
                output.fill(0);
                recovered.fill(0);
                panic!("bounded ciphertext update must not fail before GCM tag finalization: {error}");
            }
        }
        output.fill(0);
        offset = end;
        schedule_index += 1;
    }

    let mut final_output = [0u8; 16];
    match decryptor.finalize_into(&mut final_output) {
        Ok(written) => {
            assert!(!corrupt, "a modified ciphertext or tag must not authenticate");
            assert!(written <= final_output.len());
            recovered.extend_from_slice(&final_output[..written]);
            assert_eq!(recovered, plaintext);
        }
        Err(_) => {
            assert!(corrupt, "valid reference ciphertext must authenticate");
        }
    }

    final_output.fill(0);
    recovered.fill(0);
    ciphertext.fill(0);
});
