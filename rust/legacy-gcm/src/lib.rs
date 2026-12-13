use aes::cipher::{Block, BlockEncrypt, KeyInit};
use aes::Aes256;
use ghash::{universal_hash::{KeyInit as GHashKeyInit, UniversalHash}, GHash};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const BLOCK_BYTES: usize = 16;
const MAX_GCM_CIPHERTEXT_BYTES: u64 = (1u64 << 36) - 32;
const MAX_INPUT_CHUNK_BYTES: usize = 1024 * 1024;

/// Incremental AES-256-GCM decryption for the legacy MJKB single-message
/// ciphertext layout. The final 16 bytes of the input are the GCM tag.
///
/// Plaintext returned by \`update_into\` is provisional until
/// \`finalize_into\` succeeds. Callers must quarantine all output and discard
/// it if finalization fails.
pub struct Aes256GcmStreamDecryptor {
    cipher: Aes256,
    ghash: Option<GHash>,
    j0: [u8; 16],
    counter: [u8; 16],
    pending: Vec<u8>,
    ciphertext_len: u64,
    finished: bool,
}

impl Aes256GcmStreamDecryptor {
    pub fn new(key: &[u8], nonce: &[u8]) -> Result<Self, String> {
        if key.len() != KEY_BYTES {
            return Err("AES-256-GCM key must be exactly 32 bytes".to_string());
        }
        if nonce.len() != NONCE_BYTES {
            return Err("AES-GCM nonce must be exactly 12 bytes".to_string());
        }

        let cipher = Aes256::new_from_slice(key)
            .map_err(|_| "Invalid AES-256-GCM key".to_string())?;

        // H = AES_K(0^128). The 96-bit nonce form uses J0 = IV || 0x00000001.
        let mut zero_block = Block::<Aes256>::default();
        cipher.encrypt_block(&mut zero_block);
        let mut hash_key = ghash::Key::default();
        hash_key.copy_from_slice(&zero_block);
        zero_block.zeroize();

        // RustCrypto GHASH uses optimized constant-time backends. Its zeroize
        // feature clears the internal authentication key and accumulator.
        let ghash = <GHash as GHashKeyInit>::new(&hash_key);
        hash_key.zeroize();

        let mut j0 = [0u8; 16];
        j0[..NONCE_BYTES].copy_from_slice(nonce);
        j0[15] = 1;

        // GCM's first payload counter block is inc32(J0) = IV || 0x00000002.
        let mut counter = j0;
        increment_counter(&mut counter);

        Ok(Self {
            cipher,
            ghash: Some(ghash),
            j0,
            counter,
            pending: Vec::with_capacity(32),
            ciphertext_len: 0,
            finished: false,
        })
    }

    /// Consume ciphertext bytes and write the corresponding provisional
    /// plaintext into a caller-owned buffer. Up to input.len() + 15 bytes can
    /// be written because a partial ciphertext block retained from the prior
    /// update may become complete with this input. The final tag and remaining
    /// partial block stay buffered until more bytes arrive or finalization.
    pub fn update_into(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, String> {
        if self.finished {
            return Err("AES-GCM stream is already finalized".to_string());
        }
        if input.len() > MAX_INPUT_CHUNK_BYTES {
            return Err("AES-GCM input chunk exceeds the 1 MiB bound".to_string());
        }
        let required_output_len = input
            .len()
            .checked_add(BLOCK_BYTES)
            .ok_or_else(|| "AES-GCM output buffer length overflow".to_string())?;
        if output.len() < required_output_len {
            return Err("AES-GCM output buffer must hold input.length + 16 bytes".to_string());
        }

        let received = self
            .ciphertext_len
            .checked_add(self.pending.len() as u64)
            .and_then(|value| value.checked_add(input.len() as u64))
            .ok_or_else(|| "AES-GCM input length overflow".to_string())?;
        if received > MAX_GCM_CIPHERTEXT_BYTES + TAG_BYTES as u64 {
            return Err("AES-GCM message exceeds the GCM counter limit".to_string());
        }

        self.pending.extend_from_slice(input);

        // Keep the final tag and any partial ciphertext block. Processing
        // only complete blocks preserves GHASH padding semantics across every
        // possible caller chunk boundary.
        let process_len = if self.pending.len() <= TAG_BYTES {
            0
        } else {
            ((self.pending.len() - TAG_BYTES) / BLOCK_BYTES) * BLOCK_BYTES
        };
        if process_len == 0 {
            return Ok(0);
        }

        let next_ciphertext_len = self
            .ciphertext_len
            .checked_add(process_len as u64)
            .ok_or_else(|| "AES-GCM ciphertext length overflow".to_string())?;
        if next_ciphertext_len > MAX_GCM_CIPHERTEXT_BYTES {
            return Err("AES-GCM message exceeds the GCM counter limit".to_string());
        }

        self.ghash
            .as_mut()
            .ok_or_else(|| "AES-GCM hash state is already finalized".to_string())?
            .update_padded(&self.pending[..process_len]);

        let mut written = 0usize;
        for ciphertext_block in self.pending[..process_len].chunks_exact(BLOCK_BYTES) {
            let mut counter_block = Block::<Aes256>::default();
            counter_block.copy_from_slice(&self.counter);
            self.cipher.encrypt_block(&mut counter_block);
            for (index, ciphertext_byte) in ciphertext_block.iter().enumerate() {
                output[written + index] = *ciphertext_byte ^ counter_block[index];
            }
            written += BLOCK_BYTES;
            increment_counter(&mut self.counter);
            counter_block.zeroize();
        }

        self.pending.copy_within(process_len.., 0);
        self.pending.truncate(self.pending.len() - process_len);
        self.ciphertext_len = next_ciphertext_len;
        Ok(written)
    }

    /// Verify the final GCM tag and write the remaining partial block only
    /// after successful authentication. The output buffer must hold 16 bytes.
    pub fn finalize_into(&mut self, output: &mut [u8]) -> Result<usize, String> {
        if self.finished {
            return Err("AES-GCM stream is already finalized".to_string());
        }
        self.finished = true;
        if output.len() < BLOCK_BYTES {
            return Err("AES-GCM final output buffer must hold 16 bytes".to_string());
        }
        if self.pending.len() < TAG_BYTES {
            return Err("AES-GCM ciphertext is truncated before its 16-byte tag".to_string());
        }

        let partial_len = self.pending.len() - TAG_BYTES;
        let total_ciphertext_len = self
            .ciphertext_len
            .checked_add(partial_len as u64)
            .ok_or_else(|| "AES-GCM ciphertext length overflow".to_string())?;
        if total_ciphertext_len > MAX_GCM_CIPHERTEXT_BYTES {
            return Err("AES-GCM message exceeds the GCM counter limit".to_string());
        }

        let mut supplied_tag = [0u8; TAG_BYTES];
        supplied_tag.copy_from_slice(&self.pending[partial_len..]);
        let partial_ciphertext = &self.pending[..partial_len];

        let mut ghash = self
            .ghash
            .take()
            .ok_or_else(|| "AES-GCM hash state is already finalized".to_string())?;
        if !partial_ciphertext.is_empty() {
            // GHASH pads the one final partial ciphertext block exactly once.
            ghash.update_padded(partial_ciphertext);
        }

        // GCM's final GHASH block is [AAD bit length || ciphertext bit length].
        // Legacy MJKB does not use additional authenticated data.
        let ciphertext_bits = total_ciphertext_len
            .checked_mul(8)
            .ok_or_else(|| "AES-GCM ciphertext bit length overflow".to_string())?;
        let mut length_block = ghash::Block::default();
        length_block[8..].copy_from_slice(&ciphertext_bits.to_be_bytes());
        ghash.update(&[length_block]);

        // Compute the expected tag and compare it in constant time.
        let mut j0_block = Block::<Aes256>::default();
        j0_block.copy_from_slice(&self.j0);
        self.cipher.encrypt_block(&mut j0_block);
        let mut expected_tag = ghash.finalize();
        for index in 0..TAG_BYTES {
            expected_tag[index] ^= j0_block[index];
        }
        let authenticated = expected_tag.as_slice().ct_eq(&supplied_tag).unwrap_u8() == 1;

        // Decrypt the final partial block locally, but expose it only once the
        // final tag authenticates the entire original message.
        let mut final_plaintext = [0u8; BLOCK_BYTES];
        if !partial_ciphertext.is_empty() {
            let mut final_counter = Block::<Aes256>::default();
            final_counter.copy_from_slice(&self.counter);
            self.cipher.encrypt_block(&mut final_counter);
            for index in 0..partial_len {
                final_plaintext[index] = partial_ciphertext[index] ^ final_counter[index];
            }
            final_counter.zeroize();
        }

        expected_tag.as_mut_slice().zeroize();
        supplied_tag.zeroize();
        j0_block.zeroize();
        length_block.zeroize();
        self.pending.zeroize();
        self.pending.clear();

        if !authenticated {
            final_plaintext.zeroize();
            return Err("AES-GCM authentication tag verification failed".to_string());
        }

        output[..partial_len].copy_from_slice(&final_plaintext[..partial_len]);
        final_plaintext.zeroize();
        Ok(partial_len)
    }
}

impl Drop for Aes256GcmStreamDecryptor {
    fn drop(&mut self) {
        // GHash is dropped with its zeroize feature enabled.
        self.ghash.take();
        self.counter.zeroize();
        self.j0.zeroize();
        self.pending.zeroize();
        self.ciphertext_len = 0;
    }
}

fn increment_counter(counter: &mut [u8; 16]) {
    let current = u32::from_be_bytes([
        counter[12],
        counter[13],
        counter[14],
        counter[15],
    ]);
    counter[12..16].copy_from_slice(&current.wrapping_add(1).to_be_bytes());
}

#[wasm_bindgen::prelude::wasm_bindgen]
pub struct Decryptor {
    inner: Aes256GcmStreamDecryptor,
}

#[wasm_bindgen::prelude::wasm_bindgen]
impl Decryptor {
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new(key: &mut [u8], nonce: &mut [u8]) -> Result<Decryptor, wasm_bindgen::JsValue> {
        // wasm-bindgen copies JS byte arrays into linear memory for borrowed
        // slice parameters. Clear those copied inputs before the wrapper frees
        // their allocations, including on key/nonce validation errors.
        let result = Aes256GcmStreamDecryptor::new(key, nonce);
        key.zeroize();
        nonce.zeroize();

        result
            .map(|inner| Self { inner })
            .map_err(|message| wasm_bindgen::JsValue::from_str(&message))
    }

    /// Process ciphertext. The output buffer must be at least input.length + 16 bytes.
    pub fn update_into(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, wasm_bindgen::JsValue> {
        self.inner
            .update_into(input, output)
            .map_err(|message| wasm_bindgen::JsValue::from_str(&message))
    }

    /// Authenticate the message and write its final partial plaintext block.
    pub fn finalize_into(
        &mut self,
        output: &mut [u8],
    ) -> Result<usize, wasm_bindgen::JsValue> {
        self.inner
            .finalize_into(output)
            .map_err(|message| wasm_bindgen::JsValue::from_str(&message))
    }
}

#[cfg(test)]
mod tests {
    use super::{Aes256GcmStreamDecryptor, Decryptor, BLOCK_BYTES, MAX_INPUT_CHUNK_BYTES};
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    fn encrypted(plaintext: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(key).expect("valid AES-256 key");
        cipher
            .encrypt(Nonce::from_slice(nonce), plaintext)
            .expect("reference encryption succeeds")
    }

    fn decrypt_with_chunks(
        ciphertext_and_tag: &[u8],
        key: &[u8; 32],
        nonce: &[u8; 12],
        chunk_sizes: &[usize],
    ) -> Result<Vec<u8>, String> {
        let mut decryptor = Aes256GcmStreamDecryptor::new(key, nonce)?;
        let mut output = Vec::new();
        let mut offset = 0usize;
        let mut chunk_index = 0usize;
        while offset < ciphertext_and_tag.len() {
            let requested = chunk_sizes[chunk_index % chunk_sizes.len()];
            let end = (offset + requested).min(ciphertext_and_tag.len());
            let input = &ciphertext_and_tag[offset..end];
            let mut buffer = vec![0u8; input.len() + BLOCK_BYTES];
            let written = decryptor.update_into(input, &mut buffer)?;
            output.extend_from_slice(&buffer[..written]);
            buffer.fill(0);
            offset = end;
            chunk_index += 1;
        }
        let mut final_buffer = [0u8; 16];
        let written = decryptor.finalize_into(&mut final_buffer)?;
        output.extend_from_slice(&final_buffer[..written]);
        final_buffer.fill(0);
        Ok(output)
    }

    #[test]
    fn decrypts_nist_aes_256_gcm_zero_key_known_answer_vector() {
        // AES-256-GCM CAVP-style known-answer vector:
        // K = 0^256, IV = 0^96, P = 0^128, A = empty.
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let ciphertext_and_tag = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
            0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
            0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
            0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
        ];
        assert_eq!(
            encrypted(&[0u8; 16], &key, &nonce),
            ciphertext_and_tag,
            "the independent AES-GCM reference must reproduce the known-answer vector",
        );
        for chunks in [&[1usize][..], &[15, 1, 7, 9][..], &[16usize][..], &[31usize][..]] {
            assert_eq!(
                decrypt_with_chunks(&ciphertext_and_tag, &key, &nonce, chunks).unwrap(),
                [0u8; 16],
            );
        }
    }

    #[test]
    fn matches_reference_for_deterministic_random_messages_and_chunk_partitions() {
        fn next(state: &mut u64) -> u8 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            (*state >> 24) as u8
        }

        let mut state = 0x6a09_e667_f3bc_c908u64;
        for case_index in 0..160usize {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            for byte in &mut key {
                *byte = next(&mut state);
            }
            for byte in &mut nonce {
                *byte = next(&mut state);
            }

            let length = (usize::from(next(&mut state)) << 5)
                | usize::from(next(&mut state) & 0x1f);
            let mut plaintext = vec![0u8; length];
            for byte in &mut plaintext {
                *byte = next(&mut state);
            }

            let ciphertext = encrypted(&plaintext, &key, &nonce);
            let mut decryptor = Aes256GcmStreamDecryptor::new(&key, &nonce).unwrap();
            let mut recovered = Vec::with_capacity(plaintext.len());
            let mut offset = 0usize;
            while offset < ciphertext.len() {
                let requested = 1 + usize::from(next(&mut state) % 251);
                let end = (offset + requested).min(ciphertext.len());
                let input = &ciphertext[offset..end];
                let mut output = vec![0u8; input.len() + BLOCK_BYTES];
                let written = decryptor.update_into(input, &mut output).unwrap();
                assert!(written <= output.len(), "case {case_index} returned an invalid length");
                recovered.extend_from_slice(&output[..written]);
                output.fill(0);
                offset = end;
            }

            let mut final_output = [0u8; BLOCK_BYTES];
            let written = decryptor.finalize_into(&mut final_output).unwrap();
            recovered.extend_from_slice(&final_output[..written]);
            final_output.fill(0);
            assert_eq!(recovered, plaintext, "differential case {case_index}");
            recovered.fill(0);
            plaintext.fill(0);
            key.fill(0);
            nonce.fill(0);
        }
    }

    #[test]
    fn matches_rustcrypto_aes_gcm_for_partial_and_full_blocks() {
        let key = [0x31; 32];
        let nonce = [0x72; 12];
        for length in [0usize, 1, 15, 16, 17, 31, 32, 33, 255, 4096, 65_537] {
            let plaintext: Vec<u8> = (0..length)
                .map(|index| ((index * 37 + 11) & 0xff) as u8)
                .collect();
            let ciphertext = encrypted(&plaintext, &key, &nonce);
            for chunks in [&[1usize][..], &[7, 13, 16, 31, 64, 3][..], &[65_536usize][..]] {
                let recovered = decrypt_with_chunks(&ciphertext, &key, &nonce, chunks)
                    .expect("valid ciphertext authenticates");
                assert_eq!(recovered, plaintext, "failed at plaintext length {length}");
            }
        }
    }

    #[test]
    fn rejects_modified_ciphertext_and_modified_tag() {
        let key = [0x44; 32];
        let nonce = [0x19; 12];
        let plaintext = b"authenticate every byte before publishing the migration";
        let ciphertext = encrypted(plaintext, &key, &nonce);

        for offset in [0usize, ciphertext.len() - 1] {
            let mut tampered = ciphertext.clone();
            tampered[offset] ^= 1;
            assert!(
                decrypt_with_chunks(&tampered, &key, &nonce, &[11, 37, 2]).is_err(),
                "tampering at offset {offset} must fail"
            );
        }
    }

    #[test]
    fn rejects_truncated_tags_and_wrong_keys() {
        let key = [0x55; 32];
        let nonce = [0x28; 12];
        let ciphertext = encrypted(b"legacy payload", &key, &nonce);

        assert!(
            decrypt_with_chunks(&ciphertext[..ciphertext.len() - 1], &key, &nonce, &[9]).is_err()
        );
        assert!(
            decrypt_with_chunks(&ciphertext, &[0x56; 32], &nonce, &[9]).is_err()
        );
    }

    #[test]
    fn rejects_oversized_update_chunks_before_processing() {
        let key = [0x91u8; 32];
        let nonce = [0x27u8; 12];
        let mut decryptor = Aes256GcmStreamDecryptor::new(&key, &nonce).unwrap();
        let input = vec![0x33u8; MAX_INPUT_CHUNK_BYTES + 1];
        let mut output = vec![0u8; input.len() + BLOCK_BYTES];

        assert!(
            decryptor.update_into(&input, &mut output).is_err(),
            "an input chunk over the documented bound must be rejected",
        );
        assert!(decryptor.pending.is_empty());
        assert_eq!(decryptor.ciphertext_len, 0);
        output.fill(0);
    }

    #[test]
    fn failed_tag_verification_never_writes_the_final_partial_plaintext() {
        let key = [0x19u8; 32];
        let nonce = [0x81u8; 12];
        let plaintext = b"partial plaintext";
        let mut ciphertext = encrypted(plaintext, &key, &nonce);
        *ciphertext.last_mut().unwrap() ^= 1;

        let mut decryptor = Aes256GcmStreamDecryptor::new(&key, &nonce).unwrap();
        let mut output = vec![0u8; ciphertext.len() + BLOCK_BYTES];
        let written = decryptor.update_into(&ciphertext, &mut output).unwrap();
        // The complete AES blocks may be emitted provisionally; the final
        // partial block is intentionally withheld until tag verification.
        assert!(written <= plaintext.len());
        let mut final_output = [0xa5u8; BLOCK_BYTES];
        assert!(decryptor.finalize_into(&mut final_output).is_err());
        assert!(
            final_output.iter().all(|byte| *byte == 0xa5),
            "failed authentication must not copy the final partial plaintext",
        );
        output.fill(0);
        final_output.fill(0);
        ciphertext.fill(0);
    }

    #[test]
    fn rejects_invalid_lengths_and_reuse_after_finalization() {
        assert!(Aes256GcmStreamDecryptor::new(&[0u8; 31], &[0u8; 12]).is_err());
        assert!(Aes256GcmStreamDecryptor::new(&[0u8; 32], &[0u8; 11]).is_err());

        let mut wasm_key = [0x91u8; 32];
        let mut wasm_nonce = [0x27u8; 12];
        let wasm_decryptor = Decryptor::new(&mut wasm_key, &mut wasm_nonce).unwrap();
        assert!(wasm_key.iter().all(|byte| *byte == 0));
        assert!(wasm_nonce.iter().all(|byte| *byte == 0));
        drop(wasm_decryptor);

        let key = [0x33; 32];
        let nonce = [0x27; 12];
        let ciphertext = encrypted(b"x", &key, &nonce);
        let mut decryptor = Aes256GcmStreamDecryptor::new(&key, &nonce).unwrap();
        let mut buffer = [0u8; 33];
        let _ = decryptor.update_into(&ciphertext, &mut buffer).unwrap();
        let mut final_buffer = [0u8; 16];
        decryptor.finalize_into(&mut final_buffer).unwrap();
        assert!(decryptor.finalize_into(&mut final_buffer).is_err());
    }
}
