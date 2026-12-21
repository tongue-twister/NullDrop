//! Thin `wasm-bindgen` adapter over the pure-Rust incremental API.
//! Compiled only for `target_arch = "wasm32"`.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::incremental::{StreamOpener, StreamSealer};

const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0; // 2^53 - 1

/// Generates a 32-byte random DEK using the browser CSPRNG (`crypto.getRandomValues`).
#[wasm_bindgen(js_name = generateFileKey)]
pub fn wasm_generate_file_key() -> Result<Vec<u8>, JsValue> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(key.as_mut()).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(key.to_vec())
}

#[wasm_bindgen(js_name = StreamSealer)]
pub struct WasmStreamSealer {
    inner: StreamSealer,
}

#[wasm_bindgen(js_class = StreamSealer)]
impl WasmStreamSealer {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8], total_plaintext_len: f64) -> Result<WasmStreamSealer, JsValue> {
        let key_arr = Zeroizing::new(
            <[u8; 32]>::try_from(key).map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
        );
        if !total_plaintext_len.is_finite()
            || total_plaintext_len < 0.0
            || total_plaintext_len > MAX_SAFE_INTEGER_F64
            || total_plaintext_len.fract() != 0.0
        {
            return Err(JsValue::from_str("invalid plaintext length"));
        }
        let len_u64 = total_plaintext_len as u64;
        let inner =
            StreamSealer::new(&key_arr, len_u64).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmStreamSealer { inner })
    }

    #[wasm_bindgen(js_name = totalWireBytes)]
    pub fn total_wire_bytes(&self) -> f64 {
        self.inner.total_wire_bytes() as f64
    }

    #[wasm_bindgen(js_name = totalChunks)]
    pub fn total_chunks(&self) -> u32 {
        self.inner.total_chunks()
    }

    #[wasm_bindgen(js_name = nextPlaintextNeeded)]
    pub fn next_plaintext_needed(&self) -> usize {
        self.inner.next_plaintext_needed()
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    #[wasm_bindgen(js_name = nextIsFinal)]
    pub fn next_is_final(&self) -> bool {
        self.inner.next_is_final()
    }

    #[wasm_bindgen(js_name = sealNextChunk)]
    pub fn seal_next_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (chunk, _is_final) = self
            .inner
            .seal_next_chunk(plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(chunk)
    }
}

#[wasm_bindgen(js_name = StreamOpener)]
pub struct WasmStreamOpener {
    inner: StreamOpener,
}

#[wasm_bindgen(js_class = StreamOpener)]
impl WasmStreamOpener {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8], preamble: &[u8]) -> Result<WasmStreamOpener, JsValue> {
        let key_arr = Zeroizing::new(
            <[u8; 32]>::try_from(key).map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
        );
        let inner =
            StreamOpener::new(&key_arr, preamble).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmStreamOpener { inner })
    }

    #[wasm_bindgen(js_name = openChunk)]
    pub fn open_chunk(
        &mut self,
        index: u32,
        frame: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .open_chunk(index, frame, is_final)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }
}
