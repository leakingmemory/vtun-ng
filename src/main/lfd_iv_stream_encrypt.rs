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

use crate::lfd_iv_encrypt::{DecryptVec, EncryptVec, LfdIvEncryptFactory};
use crate::linkfd::{LfdMod, LfdModFactory};
use crate::mainvtun::VtunContext;
use crate::vtun_host::VtunHost;
use cipher::array::ArraySize;
use cipher::{
    BlockCipherEncClosure, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser,
    InvalidLength, Iv, IvSizeUser, Key, KeyInit, KeyIvInit, KeySizeUser, StreamCipher,
};

pub(crate) struct FixedSizeForVariableKeySizeWrapper<Cipher, KeySize> {
    cipher: Cipher,
    _phantom_key_size: std::marker::PhantomData<KeySize>,
}

impl<Cipher: KeyInit, KeySize: ArraySize + 'static> KeySizeUser
    for FixedSizeForVariableKeySizeWrapper<Cipher, KeySize>
{
    type KeySize = KeySize;
}

impl<Cipher: KeyInit, KeySize: ArraySize + 'static> KeyInit
    for FixedSizeForVariableKeySizeWrapper<Cipher, KeySize>
{
    fn new(key: &Key<Self>) -> Self {
        Self {
            cipher: match Cipher::new_from_slice(key.as_slice()) {
                Ok(cipher) => cipher,
                Err(err) => panic!("new_from_slice: {:?}", err),
            },
            _phantom_key_size: std::marker::PhantomData,
        }
    }
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        Ok(Self {
            cipher: match Cipher::new_from_slice(key) {
                Ok(cipher) => cipher,
                Err(err) => return Err(err),
            },
            _phantom_key_size: std::marker::PhantomData,
        })
    }
}

impl<Cipher: BlockSizeUser, KeySize: ArraySize + 'static> BlockSizeUser
    for FixedSizeForVariableKeySizeWrapper<Cipher, KeySize>
{
    type BlockSize = Cipher::BlockSize;
}

impl<Cipher: BlockCipherEncrypt, KeySize: ArraySize + 'static> BlockCipherEncrypt
    for FixedSizeForVariableKeySizeWrapper<Cipher, KeySize>
{
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = Self::BlockSize>) {
        self.cipher.encrypt_with_backend(f);
    }
}

pub(crate) struct StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor: KeyIvInit> {
    encryptor: StreamEncryptor,
}

impl<StreamEncryptor: KeyIvInit> KeySizeUser
    for StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>
{
    type KeySize = StreamEncryptor::KeySize;
}

impl<StreamEncryptor: KeyIvInit> IvSizeUser
    for StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>
{
    type IvSize = StreamEncryptor::IvSize;
}

impl<StreamEncryptor: KeyIvInit> KeyIvInit
    for StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>
{
    fn new(key: &Key<Self>, iv: &Iv<Self>) -> Self {
        Self {
            encryptor: StreamEncryptor::new(key, iv),
        }
    }

    fn new_from_slices(key: &[u8], iv: &[u8]) -> Result<Self, InvalidLength> {
        Ok(Self {
            encryptor: match StreamEncryptor::new_from_slices(key, iv) {
                Ok(encryptor) => encryptor,
                Err(err) => return Err(err),
            },
        })
    }
}

/*
 * The stream cipher is applied to whole blocks only, the same range the
 * block-mode EncryptVec/DecryptVec implementations in lfd_iv_encrypt cover.
 */
impl<StreamEncryptor: KeyIvInit + StreamCipher, const BLOCK_SIZE: usize> EncryptVec<BLOCK_SIZE>
    for StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>
{
    fn encrypt_mut(&mut self, buf: &mut Vec<u8>, base: usize, len: usize) -> Result<(), ()> {
        let start = (base / BLOCK_SIZE) * BLOCK_SIZE;
        let end = ((base + len) / BLOCK_SIZE) * BLOCK_SIZE;
        if start < end {
            self.encryptor.apply_keystream(&mut buf[start..end]);
        }
        Ok(())
    }
}

impl<StreamEncryptor: KeyIvInit + StreamCipher, const BLOCK_SIZE: usize> DecryptVec<BLOCK_SIZE>
    for StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>
{
    fn decrypt_mut(&mut self, buf: &mut Vec<u8>) -> Result<(), ()> {
        let end = (buf.len() / BLOCK_SIZE) * BLOCK_SIZE;
        self.encryptor.apply_keystream(&mut buf[0..end]);
        Ok(())
    }
}

pub(crate) struct LfdIvStreamEncryptFactory<
    InitEncryptor: KeyInit,
    InitDecryptor: KeyInit,
    StreamEncryptor: KeyIvInit,
    const KEY_SIZE: usize,
    const BLOCK_SIZE: usize,
> {
    _phantom_init_encryptor: std::marker::PhantomData<InitEncryptor>,
    _phantom_init_decryptor: std::marker::PhantomData<InitDecryptor>,
    _phantom_stream_encryptor: std::marker::PhantomData<StreamEncryptor>,
}

impl<
        InitEncryptor: KeyInit,
        InitDecryptor: KeyInit,
        StreamEncryptor: KeyIvInit,
        const KEY_SIZE: usize,
        const BLOCK_SIZE: usize,
    >
    LfdIvStreamEncryptFactory<InitEncryptor, InitDecryptor, StreamEncryptor, KEY_SIZE, BLOCK_SIZE>
{
    pub(crate) fn new() -> Self {
        Self {
            _phantom_init_encryptor: std::marker::PhantomData,
            _phantom_init_decryptor: std::marker::PhantomData,
            _phantom_stream_encryptor: std::marker::PhantomData,
        }
    }
}

impl<
        InitEncryptor: KeyInit + BlockModeEncrypt + 'static,
        InitDecryptor: KeyInit + BlockModeDecrypt + 'static,
        StreamEncryptor: KeyIvInit + StreamCipher + 'static,
        const KEY_SIZE: usize,
        const BLOCK_SIZE: usize,
    > LfdModFactory
    for LfdIvStreamEncryptFactory<
        InitEncryptor,
        InitDecryptor,
        StreamEncryptor,
        KEY_SIZE,
        BLOCK_SIZE,
    >
{
    fn create(&self, ctx: &VtunContext, host: &mut VtunHost) -> Result<Box<dyn LfdMod>, i32> {
        let factory = LfdIvEncryptFactory::<
            InitEncryptor,
            InitDecryptor,
            StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>,
            StreamEncryptorToEncryptorAndDecryptor<StreamEncryptor>,
            KEY_SIZE,
            BLOCK_SIZE,
        >::new();
        factory.create(ctx, host)
    }
}
