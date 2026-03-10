'use strict'

// Polyfills must be set up before importing modules that need them
import './polyfills.js'

import binding from './binding.js'
import * as bip39 from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { mnemonicToSeedSync } from '@scure/bip39'
import { HDKey } from '@scure/bip32'
import { HDKey as HDKeyEd25519 } from 'micro-key-producer/slip10.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { ed25519 } from '@noble/curves/ed25519.js'

function decodeHexPrivateKey (hex) {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Stored private key has invalid hex encoding')
  }
  return new Uint8Array(Buffer.from(hex, 'hex'))
}

/**
 * @typedef {Object} SignOptions
 * @property {string|Uint8Array} [mnemonic] - When secretType is 'mnemonic': BIP39 phrase.
 *   When secretType is 'privateKey': raw private key bytes (Uint8Array).
 *   If omitted, read from secure storage by name.
 * @property {string} [password=''] - BIP39 passphrase (ignored when secretType is 'privateKey')
 * @property {string} [path="m/44'/60'/0'/0/0"] - Derivation path (ignored when secretType is 'privateKey')
 * @property {'secp256k1'|'ed25519'} [curve='secp256k1'] - Curve to use
 * @property {Uint8Array} data - Data to sign
 * @property {string} [name='mnemonic'] - Storage entry name
 * @property {'mnemonic'|'privateKey'} [secretType='mnemonic'] - Secret type
 * @property {KeychainOptions} [opts={}] - Keychain options
 */

/**
 * @typedef {Object} KeychainOptions
 * @property {string} [service] - Keychain service name (Apple: kSecAttrService)
 * @property {string} [title] - Biometric prompt title
 * @property {'UserPresence'|'BiometryAny'|'BiometryCurrentSet'} [access_control] - Access control (Apple)
 * @property {boolean} [requireBiometric] - Require biometric authentication (Android)
 * @property {boolean} [allowDeviceCredential] - Allow device credential fallback (Android)
 * @property {string} [subtitle] - Biometric prompt subtitle (Android)
 * @property {string} [description] - Biometric prompt description (Android)
 * @property {string} [cancel] - Biometric prompt cancel button text (Android)
 */

/**
 * Sign data with a derived key.
 * @param {SignOptions} options - Sign options
 * @returns {Promise<Uint8Array>} Signature
 */
export async function sign ({
  mnemonic,
  password = '',
  path = "m/44'/60'/0'/0/0",
  curve = 'secp256k1',
  data,
  name = 'mnemonic',
  secretType = 'mnemonic',
  opts = {}
} = {}) {
  if (secretType === 'privateKey') {
    let privateKey = mnemonic
    if (typeof privateKey === 'undefined') {
      const hex = Buffer.from(await binding.readData({ ...opts, name })).toString('utf8')
      privateKey = decodeHexPrivateKey(hex)
    }
    if (curve === 'ed25519') {
      return ed25519.sign(data, privateKey)
    } else if (curve === 'secp256k1') {
      return secp256k1.sign(data, privateKey, { format: 'recovered', prehash: false })
    } else {
      throw new Error(`Unsupported curve: ${curve}`)
    }
  }

  if (typeof mnemonic === 'undefined') {
    const mnemonicBytes = await binding.readData({ ...opts, name })
    mnemonic = Buffer.from(mnemonicBytes).toString('utf8')
  }

  const seed = mnemonicToSeedSync(mnemonic, password)
  if (curve === 'ed25519') {
    const masterKey = HDKeyEd25519.fromMasterSeed(seed)
    const childKey = masterKey.derive(path)
    return ed25519.sign(data, childKey.privateKey)
  } else if (curve === 'secp256k1') {
    const masterKey = HDKey.fromMasterSeed(seed)
    const childKey = masterKey.derive(path)
    // prehash: false is CRITICAL - we receive already-hashed data (keccak256 for ETH, sha256 for BTC)
    // Without this, @noble/curves will sha256 hash it again, producing wrong signatures
    return secp256k1.sign(data, childKey.privateKey, { format: 'recovered', prehash: false })
  } else {
    throw new Error(`Unsupported curve: ${curve}`)
  }
}

/**
 * Get the public key for a derivation path.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>} Public key
 */
export async function getPublicKey ({
  mnemonic,
  password = '',
  path = "m/44'/60'/0'/0/0",
  curve = 'secp256k1',
  name = 'mnemonic',
  secretType = 'mnemonic',
  opts = {}
} = {}) {
  if (secretType === 'privateKey') {
    let privateKey = mnemonic
    if (typeof privateKey === 'undefined') {
      const hex = Buffer.from(await binding.readData({ ...opts, name })).toString('utf8')
      privateKey = decodeHexPrivateKey(hex)
    }
    if (curve === 'ed25519') {
      return ed25519.getPublicKey(privateKey)
    } else if (curve === 'secp256k1') {
      return secp256k1.getPublicKey(privateKey, true)
    } else {
      throw new Error(`Unsupported curve: ${curve}`)
    }
  }

  if (typeof mnemonic === 'undefined') {
    const mnemonicBytes = await binding.readData({ ...opts, name })
    mnemonic = Buffer.from(mnemonicBytes).toString('utf8')
  }

  const seed = mnemonicToSeedSync(mnemonic, password)
  if (curve === 'ed25519') {
    const masterKey = HDKeyEd25519.fromMasterSeed(seed)
    const childKey = masterKey.derive(path)
    return new Uint8Array(childKey.publicKey)
  } else if (curve === 'secp256k1') {
    const masterKey = HDKey.fromMasterSeed(seed)
    const childKey = masterKey.derive(path)
    return new Uint8Array(childKey.publicKey)
  } else {
    throw new Error(`Unsupported curve: ${curve}`)
  }
}

/**
 * Create a new mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>} Mnemonic bytes if returnMnemonic is true
 */
export async function createMnemonic ({
  wordCount = 12,
  returnMnemonic = false,
  storeMnemonic = true,
  name = 'mnemonic',
  opts = {}
} = {}) {
  const strengthMap = {
    12: 128,
    15: 160,
    18: 192,
    21: 224,
    24: 256
  }

  const strength = strengthMap[wordCount]
  if (!strength) {
    throw new Error('wordCount must be 12, 15, 18, 21, or 24')
  }

  const mnemonic = bip39.generateMnemonic(wordlist, strength)

  if (storeMnemonic) {
    const mnemonicBytes = Buffer.from(mnemonic, 'utf8')
    await binding.storeData(mnemonicBytes.buffer, mnemonicBytes.byteOffset, mnemonicBytes.byteLength, { ...opts, name })
  }

  if (returnMnemonic) {
    return Buffer.from(mnemonic, 'utf8')
  }

  return new Uint8Array(0)
}

/**
 * Delete stored mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function deleteMnemonic ({ name = 'mnemonic', opts = {} } = {}) {
  return binding.deleteData({ ...opts, name })
}

/**
 * Read stored mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>}
 */
export function readMnemonic ({ name = 'mnemonic', opts = {} } = {}) {
  return binding.readData({ ...opts, name })
    .then(arrayBuffer => new Uint8Array(arrayBuffer))
}

/**
 * Import a mnemonic to secure storage.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function importMnemonic ({
  mnemonic,
  name = 'mnemonic',
  validate = true,
  opts = {}
} = {}) {
  if (!mnemonic || !(mnemonic instanceof Uint8Array)) {
    return Promise.reject(new Error('mnemonic must be a Uint8Array'))
  }

  if (validate) {
    const mnemonicStr = Buffer.from(mnemonic).toString('utf8')
    if (!bip39.validateMnemonic(mnemonicStr, wordlist)) {
      return Promise.reject(new Error('invalid mnemonic'))
    }
  }

  return binding.storeData(mnemonic.buffer, mnemonic.byteOffset, mnemonic.byteLength, { ...opts, name })
}

/**
 * Import a raw private key to secure storage.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function importPrivateKey ({
  privateKey,
  name = 'private_key',
  opts = {}
} = {}) {
  if (!privateKey || !(privateKey instanceof Uint8Array)) {
    return Promise.reject(new Error('privateKey must be a Uint8Array'))
  }

  // Hex-encode to avoid null-byte truncation in the C string pipeline
  const hex = Buffer.from(privateKey).toString('hex')
  const hexBytes = Buffer.from(hex, 'utf8')
  return binding.storeData(hexBytes.buffer, hexBytes.byteOffset, hexBytes.byteLength, { ...opts, name })
}

/**
 * Read a stored private key.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>}
 */
export function readPrivateKey ({ name = 'private_key', opts = {} } = {}) {
  return binding.readData({ ...opts, name })
    .then(arrayBuffer => {
      const hex = Buffer.from(arrayBuffer).toString('utf8')
      return decodeHexPrivateKey(hex)
    })
}

/**
 * Delete a stored private key.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function deletePrivateKey ({ name = 'private_key', opts = {} } = {}) {
  return binding.deleteData({ ...opts, name })
}

/**
 * Stateful signer with auto-lock support.
 */
export class Signer {
  /**
   * @param {Object} options - Options
   * @param {number} [options.autoLockMs=30000] - Auto-lock timeout in ms
   * @param {KeychainOptions} [options.opts={}] - Keychain options
   */
  constructor ({
    autoLockMs = 30000,
    name = 'mnemonic',
    secretType = 'mnemonic',
    opts = {}
  } = {}) {
    this._autoLockMs = autoLockMs
    this._name = name
    this._secretType = secretType
    this._opts = opts
    this._mnemonic = null
    this._autoLockTimer = null
  }

  /** @private */
  async _ensureUnlocked () {
    if (!this._mnemonic) {
      const bytes = await binding.readData({ ...this._opts, name: this._name })
      if (this._secretType === 'privateKey') {
        const hex = Buffer.from(bytes).toString('utf8')
        this._mnemonic = Buffer.from(decodeHexPrivateKey(hex))
      } else {
        this._mnemonic = Buffer.from(bytes)
      }
    }
    this._resetAutoLockTimer()
  }

  /** @private */
  _resetAutoLockTimer () {
    if (this._autoLockTimer) {
      clearTimeout(this._autoLockTimer)
      this._autoLockTimer = null
    }
    if (this._autoLockMs > 0) {
      this._autoLockTimer = setTimeout(() => this.lock(), this._autoLockMs)
    }
  }

  /**
   * Lock the signer and clear secret material.
   */
  lock () {
    if (this._autoLockTimer) {
      clearTimeout(this._autoLockTimer)
      this._autoLockTimer = null
    }
    if (this._mnemonic) {
      this._mnemonic.fill(0)
      this._mnemonic = null
    }
  }

  /**
   * Check if the signer is unlocked.
   * @returns {boolean}
   */
  isUnlocked () {
    return this._mnemonic !== null
  }

  /**
   * Read the mnemonic.
   * @returns {Promise<Uint8Array>}
   */
  async readMnemonic () {
    await this._ensureUnlocked()
    return new Uint8Array(this._mnemonic)
  }

  /**
   * Sign data.
   * @param {Object} options - Sign options
   * @returns {Promise<Uint8Array>}
   */
  async sign ({
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = 'secp256k1',
    data
  } = {}) {
    await this._ensureUnlocked()

    if (this._secretType === 'privateKey') {
      const privateKey = new Uint8Array(this._mnemonic)
      if (curve === 'ed25519') {
        return ed25519.sign(data, privateKey)
      } else if (curve === 'secp256k1') {
        return secp256k1.sign(data, privateKey, { format: 'recovered', prehash: false })
      } else {
        throw new Error(`Unsupported curve: ${curve}`)
      }
    }

    const seed = mnemonicToSeedSync(this._mnemonic.toString('utf8'), password)
    if (curve === 'ed25519') {
      const masterKey = HDKeyEd25519.fromMasterSeed(seed)
      const childKey = masterKey.derive(path)
      return ed25519.sign(data, childKey.privateKey)
    } else if (curve === 'secp256k1') {
      const masterKey = HDKey.fromMasterSeed(seed)
      const childKey = masterKey.derive(path)
      // prehash: false - data is already hashed (keccak256 for ETH, sha256 for BTC)
      return secp256k1.sign(data, childKey.privateKey, { format: 'recovered', prehash: false })
    } else {
      throw new Error(`Unsupported curve: ${curve}`)
    }
  }

  /**
   * Get public key.
   * @param {Object} options - Options
   * @returns {Promise<Uint8Array>}
   */
  async getPublicKey ({
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = 'secp256k1'
  } = {}) {
    await this._ensureUnlocked()

    if (this._secretType === 'privateKey') {
      const privateKey = new Uint8Array(this._mnemonic)
      if (curve === 'ed25519') {
        return ed25519.getPublicKey(privateKey)
      } else if (curve === 'secp256k1') {
        return secp256k1.getPublicKey(privateKey, true)
      } else {
        throw new Error(`Unsupported curve: ${curve}`)
      }
    }

    const seed = mnemonicToSeedSync(this._mnemonic.toString('utf8'), password)
    if (curve === 'ed25519') {
      const masterKey = HDKeyEd25519.fromMasterSeed(seed)
      const childKey = masterKey.derive(path)
      return new Uint8Array(childKey.publicKey)
    } else if (curve === 'secp256k1') {
      const masterKey = HDKey.fromMasterSeed(seed)
      const childKey = masterKey.derive(path)
      return new Uint8Array(childKey.publicKey)
    } else {
      throw new Error(`Unsupported curve: ${curve}`)
    }
  }
}

export default Signer
