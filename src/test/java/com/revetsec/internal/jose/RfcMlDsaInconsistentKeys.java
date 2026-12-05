/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.revetsec.internal.jose;

/**
 * Two of the inconsistent ML-DSA-44 private keys of RFC 9881 Appendix C.4, in standard base64 of their DER: version 0
 * {@code PrivateKeyInfo} structures holding only an {@code expandedKey}. The RFC marks them as purposely bad; they are
 * test vectors for a signer's self-verification and must never sign anything else. Both belong with the ML-DSA-44
 * public key of Appendix C.2 ({@link RfcMlDsaCertificates#ML_DSA_44_PUBLIC_KEY}): their expanded keys start with its
 * seed rho. The values were transcribed from the PEM blocks of the RFC's text, read from rfc-editor.org on 2026-12-03
 * (SHA-256 of the text file 20ae3b519bc69e32...). The first example of Appendix C.4, whose seed and expanded key
 * disagree, is not transcribed.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
public final class RfcMlDsaInconsistentKeys {

	/**
	 * RFC 9881 Appendix C.4, the second example (2,588 bytes of DER): its {@code tr} does not match the C.2 public key,
	 * so its signatures fail under that key.
	 */
	public static final String ML_DSA_44_TR_MISMATCH = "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"
			+ "xYfXE3MihN6dvTxyF7BoniHY6w/2lmg=";

	/**
	 * RFC 9881 Appendix C.4, the third example (2,588 bytes of DER): its {@code t0} does not match the {@code t} that
	 * its {@code s1} and {@code s2} imply, which leaves its signatures valid under the C.2 public key.
	 */
	public static final String ML_DSA_44_T0_MISMATCH = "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"
			+ "xYfXE3MihN6dvTxyF7BoniHY6w/2lmg=";

	private RfcMlDsaInconsistentKeys() {
		// Constants only.
	}
}
