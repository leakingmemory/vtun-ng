/*
   Copyright (C) 2025 Jan-Espen Oversand <sigsegv@radiotube.org>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 2 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
*/

/*
 * Known-answer tests guarding wire compatibility of the encryption modes.
 * The expected values were produced by the implementation built on
 * cipher 0.4 / blowfish 0.9 / sha2 0.10, so any dependency upgrade that
 * changes what goes on the wire fails here.
 */

use crate::lfd_gcm_encrypt::{LfdGcmDecrypt, LfdGcmEncrypt};
use crate::lfd_iv_encrypt::{DecryptVec, EncryptVec};
use crate::lfd_iv_stream_encrypt::{
    FixedSizeForVariableKeySizeWrapper, StreamEncryptorToEncryptorAndDecryptor,
};
use crate::{challenge, challenge2};
use aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use aes_gcm_siv::{Aes128GcmSiv, Aes256GcmSiv};
use blowfish::Blowfish;
use chacha20poly1305::ChaCha20Poly1305;
use cipher::consts::{U16, U32};
use cipher::{KeyInit, KeyIvInit};

const EXPECTED: &[(&str, &str)] = &[
    ("bf128ecb", "729c1d26b0b68a2b81613c65b60d50b627c75f1d03dc1298413061d4881ef1d6:dd6097548965a38bb8030cd025c0b20e3f84678ed220a32b"),
    ("bf256ecb", "c3ca3695d8619e58d64bb6d537942a59b3955aea03ebccea383f09ab75616a92:3032e2c8198f7d6bb73f9639a74ae6d7987024cf0f65f797"),
    ("aes128ecb", "0635a05884167bf2391ca05e4395ab795fde0265a56b2b43fb60095320cbef6de593bb1ae9bb8b3d1e28a3eecdeed8ec72b82481f2e83422e030d0946c687d3f:f7a37ff19cc94f8e50b3999ae874a52e630f3124bba114837eddd4b62765e8fd65e3e863b67da8caf20d731bde2f1c87"),
    ("aes256ecb", "42731e57012427d334432f7ca5cdc32dbed32730f4ba169d43888591b91f42c6fd56c33987e10274c449a004d7b86a58c95dc66accf5e3d80fef04efd1df9044:8bbd3b7e9e60944c040762497801f2742f12f65471e86981fe7cd9c1ad65b1cd1d191918b00c3c37b0a15d9c567d8ab1"),
    ("bf128cbc", "61522e5141587f2e6a10a4ccfb36fa0b21d4a1e8aa6aa50fa334c6639d77f283:4e78215520982a86cf07bab28362bb4bd8271a490cfd1f95"),
    ("bf256cbc", "b00ab6900cedea04946c24051498bddb6c2614b6593e70418bc4f0899706fa70:a420bfa01bd26b4230dd358fea2698e6eff6d7799a7da9f8"),
    ("aes128cbc", "c865f34eafba14cbead50d39b1b1e8956eaa6bf0ef385b70bbc87bf98e40909e6c809b8bd39af7ad62be5f2b334dda980dea627030af6a8ff7972f9e43d7e38a:9c0d3e954579cfc3e0ad7d59b55e0140dd1cfee463f258c1c409b1e6e32101336a40604ad410ecb93d7ef4a35c19c5a1"),
    ("aes256cbc", "262d3ce013177d78544b72e10a0d776a4d80f2314aec02692f62c4f2290502f5d99957ad132c86d44c483355ea828004c92feea1a40b1106a97bfe3f0be87878:1e23ac1a40b42545f6b4c39e40ed7739d31c6c60fae3dfc91ca0aaf8c60d846723ac44849569569397d0f1ebde5508a8"),
    ("bf128cfb", "36acc5756c3db7d412fd974cbba72941c9c1edd46ed9fcfc8dc0b86b59fecbde:192348c5b4946dd84b2035236e16ffd61d2fed619dfdcc88"),
    ("bf256cfb", "a88ba4373af8f20af0bde9aa729840e8e28d9bd01da4bd39d05fea9c58a74608:1e744289c881a368aa38d180745d977f38e28d0b37c2e489"),
    ("aes128cfb", "62635e9dda18ee626f41c41316cf64c537f494f6e0d370eb3ca4d7daa20b8804c368e516cb8ddf3263ff3b97c3b0b518781f2e4375c1632a21d7c3623ceee09e:dc8bdd7a71ec07a7de0db572936edc289c31215d1549d1b2c693ce010602a57dbb98d524bffcd7b2f0fd625cbd42c0fe"),
    ("aes256cfb", "ad986633a6b33ccc7a2ab5bdd72efe03ec671055a801ff9a1b6e98b07ef808a91531afcb408df5c73db79992818c871ac95c25c6629355f2f36bb7c102e070e2:443d5e27eb076ce4e430c413069a24bde002626e4f5b6a77e45473f7de22a99f49b06078250abd8dfd08dab431157ad2"),
    ("bf128ofb", "36acc5756c3db7d4ada2218a78cf436c6a13bcd8171e71631a0e6d16d4589dcd:f9e86589679d6a7daa0cf2c31498b4447a0f65ff9fb4c021"),
    ("bf256ofb", "a88ba4373af8f20a31dad7f390047ede3c2ff87df8300a1ff153d75792761cd4:9ebc843ead566d346afaece856b67248455e2e2f169e52a8"),
    ("aes128ofb", "62635e9dda18ee626f41c41316cf64c579ec6e97b09caae792834d248877adfcce8a81a9f129f4cfb3bbcd6a25a30ba6c6cd6505138dce8c3a6e39ae49bcd304:3104ac4805ad64c712a0c7b59bc9ab8406babee723f428ee95635fb8902f5e9be053fe60f2027d958ce8744a8802a7a9"),
    ("aes256ofb", "ad986633a6b33ccc7a2ab5bdd72efe031629da8712b12f6d7c2b4012461e31c8c7fea5afa98724fd0b686b1c44897c896144a48ca4759564ff36bca0c773727e:480954509bad671c9deac18ec46244aa51c61583a7c0facb09b9b28e0fd0c2ede5fff9563d384fa07b56edac3e96c881"),
    ("aes128gcm", "462a4f2d7828814fc9023202cd12d92d3c2099518f97d46c7123f0c4585992a68ab84492c625ea803153b111bf5cc6d5990bcafc0202570372d479588f7cc27a9f0b2cd095638537c15de35cf038468e:071ceccd036f3951204d601668561fe4f6dd1002ac6ac9e831c2ee5af135ac3eab81681edf67c0739825bf144525677d582bbb1de9765cb0c5b4822efa24bafb"),
    ("aes256gcm", "a8ddff41016ac5a11beb75b09e654d1689beb1ac9f068dd28d9c3610368ee33697a32ec14414a3b6f71db583e151aeb18d58409ab4f2f619fb8507e6eb407a14a3e106808e12afeb9d3bb858a798ef4d:b4efc10e56bb93c1d1a5dd28a343f733cde3c91ce1b48ae14910f2be533b361d6aa588afad6782e40500ee52e6dc138debe3c3e0e457ee80a5fa9bf598b4ff38"),
    ("aes128gcmsiv", "39cd6ab106a9d71893b5be6f4660f7ccb2b36c3e68d8a19aaacd1ca8a6be9e215d7c311728ced51b0ccffcbcb9c4a9c3008798c327ffdc23eb171362e53614e3890ed9c48ecb1460c6fbe4fba94cb63d:63400431ed8a7c8fdbdc8e2f3afcbe74f5237513da09a7f39b278086e58d4f0166a8508293a1b72c597c3a8e6ec482da2e3ba0f48b21a15d9c817204647babfe"),
    ("aes256gcmsiv", "ab4f4e977fe07558e122a8a0431b720c490a0cb1cad45917e67dcc19e39c8eaa9b8b07455fb030d6259cd5ac25853a0d3daf79e61637e9570aa9dc007ba1128a296943e2b14a44209876b3261ea02362:f5b3437609fe054e11eaf3baa48ab00f59dde3d1d0b8b5bf5bc1b14a131d7aacc829e2f19cb279f9c9500fb2869739da214ef88f10c0c9c7d25a4f340abc8a09"),
    ("chacha20poly1305", "1ae5bbde4fcdd7bcae5d8d70c2d5e9808b1661ce56acdedef481007db21b220f7b57b078d76eee9eae0e99a0bf13595639ff73db4805ec360c15bd6d7080130458f7a6a83ce6f9b2bf6feddbe2e90ffe:2f193af25265210111ea65bf17fc9c7df4231bd4c55f63dfcce3e0da00598e8468fea07c2fde43cc66b3c2b257832de944426cc52c9e72956ca879d2696e0fe1"),
    ("challenge", "923b345f7150a6265139ea5071adc827"),
    ("challenge2", "be6a5354b1ab49ca615ef79648fe5201"),
    ("mix_in_bytes", "fafe93ecfce59e2f6df63e9514f35ac8"),
    ("digest_passwd", "6198515cdc26377f9fd49de5d4edc51e3d432f10ca28ef80915dc1fe7940bf67"),
];

fn pattern(len: usize, mul: usize, add: usize) -> Vec<u8> {
    (0..len).map(|i| (i * mul + add) as u8).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Encrypts two consecutive messages with the same encryptor (to cover
/// state carried between calls, and a non-zero base offset), checks that the
/// decryptor restores the plaintext and returns the hex of both ciphertexts.
fn run<E: EncryptVec<BS>, D: DecryptVec<BS>, const BS: usize>(mut enc: E, mut dec: D) -> String {
    let msg1 = pattern(BS * 4, 7, 3);
    let mut buf1 = msg1.clone();
    let len1 = buf1.len();
    enc.encrypt_mut(&mut buf1, 0, len1).unwrap();

    let msg2 = pattern(BS * 3, 11, 5);
    let mut buf2 = vec![0u8; BS];
    buf2.extend_from_slice(&msg2);
    enc.encrypt_mut(&mut buf2, BS, msg2.len()).unwrap();
    let ct2 = buf2[BS..].to_vec();

    let mut pt1 = buf1.clone();
    dec.decrypt_mut(&mut pt1).unwrap();
    assert_eq!(pt1, msg1);
    let mut pt2 = ct2.clone();
    dec.decrypt_mut(&mut pt2).unwrap();
    assert_eq!(pt2, msg2);

    format!("{}:{}", hex(&buf1), hex(&ct2))
}

fn ecb<E: KeyInit + EncryptVec<BS>, D: KeyInit + DecryptVec<BS>, const BS: usize>(
    key_len: usize,
) -> String {
    let key = pattern(key_len, 13, 1);
    run::<E, D, BS>(
        E::new_from_slice(&key).unwrap(),
        D::new_from_slice(&key).unwrap(),
    )
}

fn with_iv<E: KeyIvInit + EncryptVec<BS>, D: KeyIvInit + DecryptVec<BS>, const BS: usize>(
    key_len: usize,
    iv_len: usize,
) -> String {
    let key = pattern(key_len, 13, 1);
    let iv = pattern(iv_len, 17, 9);
    run::<E, D, BS>(
        E::new_from_slices(&key, &iv).unwrap(),
        D::new_from_slices(&key, &iv).unwrap(),
    )
}

type Ofb<C> = StreamEncryptorToEncryptorAndDecryptor<ofb::Ofb<C>>;

fn compute() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();

    out.push((
        "bf128ecb",
        ecb::<ecb::Encryptor<Blowfish>, ecb::Decryptor<Blowfish>, 8>(16),
    ));
    out.push((
        "bf256ecb",
        ecb::<ecb::Encryptor<Blowfish>, ecb::Decryptor<Blowfish>, 8>(32),
    ));
    out.push((
        "aes128ecb",
        ecb::<ecb::Encryptor<Aes128>, ecb::Decryptor<Aes128>, 16>(16),
    ));
    out.push((
        "aes256ecb",
        ecb::<ecb::Encryptor<Aes256>, ecb::Decryptor<Aes256>, 16>(32),
    ));

    out.push((
        "bf128cbc",
        with_iv::<cbc::Encryptor<Blowfish>, cbc::Decryptor<Blowfish>, 8>(16, 8),
    ));
    out.push((
        "bf256cbc",
        with_iv::<cbc::Encryptor<Blowfish>, cbc::Decryptor<Blowfish>, 8>(32, 8),
    ));
    out.push((
        "aes128cbc",
        with_iv::<cbc::Encryptor<Aes128>, cbc::Decryptor<Aes128>, 16>(16, 16),
    ));
    out.push((
        "aes256cbc",
        with_iv::<cbc::Encryptor<Aes256>, cbc::Decryptor<Aes256>, 16>(32, 16),
    ));

    out.push((
        "bf128cfb",
        with_iv::<cfb_mode::Encryptor<Blowfish>, cfb_mode::Decryptor<Blowfish>, 8>(16, 8),
    ));
    out.push((
        "bf256cfb",
        with_iv::<cfb_mode::Encryptor<Blowfish>, cfb_mode::Decryptor<Blowfish>, 8>(32, 8),
    ));
    out.push((
        "aes128cfb",
        with_iv::<cfb_mode::Encryptor<Aes128>, cfb_mode::Decryptor<Aes128>, 16>(16, 16),
    ));
    out.push((
        "aes256cfb",
        with_iv::<cfb_mode::Encryptor<Aes256>, cfb_mode::Decryptor<Aes256>, 16>(32, 16),
    ));

    out.push((
        "bf128ofb",
        with_iv::<
            Ofb<FixedSizeForVariableKeySizeWrapper<Blowfish, U16>>,
            Ofb<FixedSizeForVariableKeySizeWrapper<Blowfish, U16>>,
            8,
        >(16, 8),
    ));
    out.push((
        "bf256ofb",
        with_iv::<
            Ofb<FixedSizeForVariableKeySizeWrapper<Blowfish, U32>>,
            Ofb<FixedSizeForVariableKeySizeWrapper<Blowfish, U32>>,
            8,
        >(32, 8),
    ));
    out.push(("aes128ofb", with_iv::<Ofb<Aes128>, Ofb<Aes128>, 16>(16, 16)));
    out.push(("aes256ofb", with_iv::<Ofb<Aes256>, Ofb<Aes256>, 16>(32, 16)));

    out.push((
        "aes128gcm",
        with_iv::<LfdGcmEncrypt<Aes128Gcm, 16>, LfdGcmDecrypt<Aes128Gcm, 16>, 16>(16, 16),
    ));
    out.push((
        "aes256gcm",
        with_iv::<LfdGcmEncrypt<Aes256Gcm, 16>, LfdGcmDecrypt<Aes256Gcm, 16>, 16>(32, 16),
    ));
    out.push((
        "aes128gcmsiv",
        with_iv::<LfdGcmEncrypt<Aes128GcmSiv, 16>, LfdGcmDecrypt<Aes128GcmSiv, 16>, 16>(16, 16),
    ));
    out.push((
        "aes256gcmsiv",
        with_iv::<LfdGcmEncrypt<Aes256GcmSiv, 16>, LfdGcmDecrypt<Aes256GcmSiv, 16>, 16>(32, 16),
    ));
    out.push((
        "chacha20poly1305",
        with_iv::<LfdGcmEncrypt<ChaCha20Poly1305, 16>, LfdGcmDecrypt<ChaCha20Poly1305, 16>, 16>(
            32, 16,
        ),
    ));

    {
        let mut chal = pattern(challenge::VTUN_CHAL_SIZE, 19, 7);
        let orig = chal.clone();
        challenge::encrypt_chal(&mut chal, "s3cret passw0rd");
        let ct = hex(&chal);
        challenge::decrypt_chal(&mut chal, "s3cret passw0rd");
        assert_eq!(chal, orig);
        out.push(("challenge", ct));
    }
    {
        let mut chal = pattern(16, 23, 11);
        let orig = chal.clone();
        challenge2::encrypt_challenge(&mut chal, "s3cret passw0rd").unwrap();
        let ct = hex(&chal);
        challenge2::decrypt_challenge(&mut chal, "s3cret passw0rd").unwrap();
        assert_eq!(chal, orig);
        out.push(("challenge2", ct));
    }
    {
        let mut buf = pattern(16, 29, 13);
        challenge2::mix_in_bytes(&mut buf, b"mix-in data");
        out.push(("mix_in_bytes", hex(&buf)));
    }
    out.push((
        "digest_passwd",
        hex(&challenge2::digest_passwd(
            &pattern(16, 31, 17),
            "s3cret passw0rd",
        )),
    ));

    out
}

#[test]
fn encryption_wire_compatibility() {
    let actual = compute();
    let mut failures = Vec::new();
    for (name, value) in &actual {
        println!("    (\"{}\", \"{}\"),", name, value);
        match EXPECTED.iter().find(|(n, _)| n == name) {
            Some((_, expected)) if expected == value => {}
            Some(_) => failures.push(format!("{}: ciphertext changed", name)),
            None => failures.push(format!("{}: no expected value", name)),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
