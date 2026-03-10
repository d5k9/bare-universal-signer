import test from 'brittle'
import { createMnemonic, sign, getPublicKey, importMnemonic, importPrivateKey, readPrivateKey, deletePrivateKey, Signer } from './src/index.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { ed25519 } from '@noble/curves/ed25519.js'

const TEST_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

test('createMnemonic - creates 12 word mnemonic', async (t) => {
  const mnemonic = await createMnemonic({
    wordCount: 12,
    returnMnemonic: true,
    storeMnemonic: false
  })
  const words = Buffer.from(mnemonic).toString('utf8').split(' ')
  t.is(words.length, 12)
})

test('createMnemonic - creates 24 word mnemonic', async (t) => {
  const mnemonic = await createMnemonic({
    wordCount: 24,
    returnMnemonic: true,
    storeMnemonic: false
  })
  const words = Buffer.from(mnemonic).toString('utf8').split(' ')
  t.is(words.length, 24)
})

test('sign with secp256k1', async (t) => {
  const data = Buffer.from('test message to sign')
  const sig = await sign({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0/0",
    curve: 'secp256k1',
    data
  })
  t.ok(sig instanceof Uint8Array)
  t.is(sig.length, 65)
})

test('getPublicKey with secp256k1', async (t) => {
  const pubKey = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0/0",
    curve: 'secp256k1'
  })
  t.is(pubKey.length, 33)
})

test('sign with ed25519', async (t) => {
  const data = Buffer.from('test message to sign')
  const sig = await sign({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0'/0'",
    curve: 'ed25519',
    data
  })
  t.is(sig.length, 64)
})

test('getPublicKey with ed25519', async (t) => {
  const pubKey = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0'/0'",
    curve: 'ed25519'
  })
  t.is(pubKey.length, 33)
})

test('different paths produce different keys', async (t) => {
  const pubKey1 = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0/0",
    curve: 'secp256k1'
  })
  const pubKey2 = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    path: "m/44'/60'/0'/0/1",
    curve: 'secp256k1'
  })
  t.not(Buffer.from(pubKey1).toString('hex'), Buffer.from(pubKey2).toString('hex'))
})

test('password changes derived keys', async (t) => {
  const pubKey1 = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    password: '',
    path: "m/44'/60'/0'/0/0",
    curve: 'secp256k1'
  })
  const pubKey2 = await getPublicKey({
    mnemonic: TEST_MNEMONIC,
    password: 'secret',
    path: "m/44'/60'/0'/0/0",
    curve: 'secp256k1'
  })
  t.not(Buffer.from(pubKey1).toString('hex'), Buffer.from(pubKey2).toString('hex'))
})

test('importPrivateKey - rejects non-Uint8Array', async (t) => {
  await t.exception(async () => {
    await importPrivateKey({ privateKey: 'string key' })
  }, /must be a Uint8Array/)

  await t.exception(async () => {
    await importPrivateKey({ privateKey: null })
  }, /must be a Uint8Array/)
})

test('importPrivateKey - rejects when no privateKey provided', async (t) => {
  await t.exception(async () => {
    await importPrivateKey({})
  }, /must be a Uint8Array/)
})

test('importMnemonic - rejects non-Uint8Array', async (t) => {
  await t.exception(async () => {
    await importMnemonic({ mnemonic: 'string mnemonic' })
  }, /must be a Uint8Array/)

  await t.exception(async () => {
    await importMnemonic({ mnemonic: null })
  }, /must be a Uint8Array/)
})

test('importMnemonic - rejects invalid mnemonic when validate=true', async (t) => {
  const invalidMnemonic = Buffer.from('invalid mnemonic words here', 'utf8')
  await t.exception(async () => {
    await importMnemonic({ mnemonic: invalidMnemonic, validate: true })
  }, /invalid mnemonic/)
})

test('Signer - isUnlocked returns false initially', (t) => {
  const s = new Signer()
  t.is(s.isUnlocked(), false)
})

test('Signer - lock clears state', (t) => {
  const s = new Signer()
  s._mnemonic = Buffer.from(TEST_MNEMONIC, 'utf8')
  t.is(s.isUnlocked(), true)

  s.lock()
  t.is(s.isUnlocked(), false)
  t.is(s._mnemonic, null)
})

test('Signer - lock zeroes buffer before clearing', (t) => {
  const s = new Signer()
  const original = Buffer.from(TEST_MNEMONIC, 'utf8')
  s._mnemonic = original

  s.lock()

  const allZeros = original.every(byte => byte === 0)
  t.is(allZeros, true)
})

test('Signer - auto-lock timer clears mnemonic', async (t) => {
  const s = new Signer({ autoLockMs: 50 })
  s._mnemonic = Buffer.from(TEST_MNEMONIC, 'utf8')
  s._resetAutoLockTimer()

  t.is(s.isUnlocked(), true)

  await new Promise(resolve => setTimeout(resolve, 100))

  t.is(s.isUnlocked(), false)
})

test('Signer - manual lock cancels auto-lock timer', (t) => {
  const s = new Signer({ autoLockMs: 1000 })
  s._mnemonic = Buffer.from(TEST_MNEMONIC, 'utf8')
  s._resetAutoLockTimer()

  t.ok(s._autoLockTimer !== null)

  s.lock()

  t.is(s._autoLockTimer, null)
})

test('Signer - autoLockMs 0 disables auto-lock', (t) => {
  const s = new Signer({ autoLockMs: 0 })
  s._mnemonic = Buffer.from(TEST_MNEMONIC, 'utf8')
  s._resetAutoLockTimer()

  t.is(s._autoLockTimer, null)
})

test('sign with secretType privateKey - secp256k1', async (t) => {
  const privateKey = secp256k1.utils.randomSecretKey()
  const data = Buffer.from('test message to sign')
  const sig = await sign({
    mnemonic: privateKey,
    curve: 'secp256k1',
    secretType: 'privateKey',
    data
  })
  t.ok(sig instanceof Uint8Array)
  t.is(sig.length, 65)
})

test('sign with secretType privateKey - ed25519', async (t) => {
  const privateKey = ed25519.utils.randomSecretKey()
  const data = Buffer.from('test message to sign')
  const sig = await sign({
    mnemonic: privateKey,
    curve: 'ed25519',
    secretType: 'privateKey',
    data
  })
  t.is(sig.length, 64)
})

test('getPublicKey with secretType privateKey - secp256k1', async (t) => {
  const privateKey = secp256k1.utils.randomSecretKey()
  const pubKey = await getPublicKey({
    mnemonic: privateKey,
    curve: 'secp256k1',
    secretType: 'privateKey'
  })
  const expected = secp256k1.getPublicKey(privateKey, true)
  t.alike(pubKey, expected)
})

test('getPublicKey with secretType privateKey - ed25519', async (t) => {
  const privateKey = ed25519.utils.randomSecretKey()
  const pubKey = await getPublicKey({
    mnemonic: privateKey,
    curve: 'ed25519',
    secretType: 'privateKey'
  })
  const expected = ed25519.getPublicKey(privateKey)
  t.alike(pubKey, expected)
})

test('sign with secretType privateKey verifies correctly - secp256k1', async (t) => {
  const privateKey = secp256k1.utils.randomSecretKey()
  const data = Buffer.from('verify this message')
  const sig = await sign({
    mnemonic: privateKey,
    curve: 'secp256k1',
    secretType: 'privateKey',
    data
  })
  const pubKey = await getPublicKey({
    mnemonic: privateKey,
    curve: 'secp256k1',
    secretType: 'privateKey'
  })
  // Recovery byte is first; compact r,s is bytes 1-64
  // prehash: false must match what sign() uses
  const valid = secp256k1.verify(sig.subarray(1, 65), data, pubKey, { prehash: false })
  t.ok(valid)
})

test('sign with secretType privateKey verifies correctly - ed25519', async (t) => {
  const privateKey = ed25519.utils.randomSecretKey()
  const data = Buffer.from('verify this message')
  const sig = await sign({
    mnemonic: privateKey,
    curve: 'ed25519',
    secretType: 'privateKey',
    data
  })
  const pubKey = await getPublicKey({
    mnemonic: privateKey,
    curve: 'ed25519',
    secretType: 'privateKey'
  })
  const valid = ed25519.verify(sig, data, pubKey)
  t.ok(valid)
})

test('Signer with secretType privateKey - sign and getPublicKey', async (t) => {
  const privateKey = secp256k1.utils.randomSecretKey()
  const s = new Signer({ secretType: 'privateKey' })
  s._mnemonic = Buffer.from(privateKey)

  const data = Buffer.from('signer test message')
  const sig = await s.sign({ curve: 'secp256k1', data })
  t.ok(sig instanceof Uint8Array)
  t.is(sig.length, 65)

  const pubKey = await s.getPublicKey({ curve: 'secp256k1' })
  const expected = secp256k1.getPublicKey(privateKey, true)
  t.alike(pubKey, expected)

  s.lock()
})
