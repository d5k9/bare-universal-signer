const binding = require('./binding')
const crypto = require('bare-crypto')

// Polyfills must be set up before importing modules that need them
if (!global.TextEncoder) {
    const { TextEncoder } = require('bare-encoding');
    global.TextEncoder = TextEncoder;
}

if (!global.TextDecoder) {
    const { TextDecoder } = require('bare-encoding');
    global.TextDecoder = TextDecoder;
}

if (!global.crypto) {
    global.crypto = {};
}

if (!global.crypto.getRandomValues) {
    global.crypto.getRandomValues = function(buffer) {
        const bytes = crypto.randomBytes(buffer.length);
        buffer.set(bytes);
        return buffer;
    };
}

const bip39 = require('@scure/bip39');
const { wordlist } = require('@scure/bip39/wordlists/english.js');
const { mnemonicToSeedSync } = require('@scure/bip39');
const { HDKey } = require('@scure/bip32');
const { HDKey: HDKeyEd25519 } = require('micro-key-producer/slip10.js');
const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { ed25519 } = require('@noble/curves/ed25519.js');

exports.sign = async function({
    mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = "secp256k1",
    data,
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
                // opts.title: biometric prompt title (iOS/macOS only)
} = {}) {
    if (typeof(mnemonic) === 'undefined') {
        const mnemonicBytes = await binding.readMnemonic(opts);
        mnemonic = Buffer.from(mnemonicBytes).toString('utf8');
    }

    const seed = mnemonicToSeedSync(mnemonic, password);
    if (curve === 'ed25519') {
        const masterKey = HDKeyEd25519.fromMasterSeed(seed);
        const childKey = masterKey.derive(path);
        const signature = ed25519.sign(data, childKey.privateKey);
        return signature;
    } else if (curve === 'secp256k1') {
        const masterKey = HDKey.fromMasterSeed(seed);
        const childKey = masterKey.derive(path);
        const signature = secp256k1.sign(data, childKey.privateKey, { format: 'recovered' });
        return signature;
    } else {
        throw new Error(`Unsupported curve: ${curve}`);
    }
}


exports.getPublicKey = async function({
    mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = "secp256k1",
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
                // opts.title: biometric prompt title (iOS/macOS only)
} = {}) {
    if (typeof(mnemonic) === 'undefined') {
        const mnemonicBytes = await binding.readMnemonic(opts);
        mnemonic = Buffer.from(mnemonicBytes).toString('utf8');
    }

    const seed = mnemonicToSeedSync(mnemonic, password);
    if (curve === 'ed25519') {
        const masterKey = HDKeyEd25519.fromMasterSeed(seed);
        const childKey = masterKey.derive(path);
        return new Uint8Array(childKey.publicKey);
    } else if (curve === 'secp256k1') {
        const masterKey = HDKey.fromMasterSeed(seed);
        const childKey = masterKey.derive(path);
        return new Uint8Array(childKey.publicKey);
    } else {
        throw new Error(`Unsupported curve: ${curve}`);
    }
}

// exports.getExtendedPublicKey = async function({
//     mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
//     password = '',
//     path = "m/44'/0'/0'",
//     curve = "secp256k1",
//     network = "testnet",  // "testnet" or "mainnet"
//     opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
//                 // opts.service: keychain service name (default: "bare-signer-service")
//                 // opts.account: keychain account name (default: "mnemonic")
//                 // opts.title: biometric prompt title (iOS/macOS only)
// } = {}) {
//     if (curve !== 'secp256k1') {
//         throw new Error(`Extended public keys are only supported for secp256k1 curve, got: ${curve}`);
//     }

//     if (typeof(mnemonic) === 'undefined') {
//         const mnemonicBytes = await binding.readMnemonic(opts);
//         mnemonic = Buffer.from(mnemonicBytes).toString('utf8');
//     }

//     const seed = mnemonicToSeedSync(mnemonic, password);
//     // Define version bytes based on network
//     // Testnet: tpub/tprv
//     // Mainnet: xpub/xprv
//     const versions = network === 'mainnet' 
//         ? { public: 0x0488B21E, private: 0x0488ADE4 }  // xpub/xprv
//         : { public: 0x043587CF, private: 0x04358394 }; // tpub/tprv

//     const masterKey = HDKey.fromMasterSeed(seed, versions);
//     const childKey = masterKey.derive(path);
    
//     return childKey.publicExtendedKey;
// }

exports.createMnemonic = async function({
    wordCount = 12,         // number of words in mnemonic: 12, 15, 18, 21, or 24
    returnMnemonic = false, // if true, function returns the mnemonic as a Uint8Array
    storeMnemonic = true,   // if true, mnemonic is stored securely in the system keystore
    opts = {},              // options for keychain/keystore storage (iOS/macOS only)
                            // opts.service: keychain service name (default: "bare-signer-service")
                            // opts.account: keychain account name (default: "mnemonic")
                            // opts.access_control: biometric requirement
                            //   - "UserPresence": device passcode or biometrics (default)
                            //   - "BiometryAny": any enrolled biometric (Touch ID or Face ID)
                            //   - "BiometryCurrentSet": current enrolled biometrics only
} = {}) {
    const strengthMap = {
        12: 128,
        15: 160,
        18: 192,
        21: 224,
        24: 256
    };

    const strength = strengthMap[wordCount];
    if (!strength) {
        throw new Error('wordCount must be 12, 15, 18, 21, or 24');
    }

    const mnemonic = bip39.generateMnemonic(wordlist, strength);

    if (storeMnemonic) {
        const mnemonicBytes = Buffer.from(mnemonic, 'utf8');
        await binding.storeMnemonic(mnemonicBytes.buffer, mnemonicBytes.byteOffset, mnemonicBytes.byteLength, opts);
    }

    if (returnMnemonic) {
        return Buffer.from(mnemonic, 'utf8');
    }

    return new Uint8Array(0);
}

exports.deleteMnemonic = function({
    opts = {},  // options for keychain/keystore deletion (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
} = {}) {
    return binding.deleteMnemonic(opts);
}

exports.readMnemonic = function({
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
                // opts.title: biometric prompt title (iOS/macOS only)
} = {}) {
    return binding.readMnemonic(opts)
        .then(arrayBuffer => new Uint8Array(arrayBuffer));
}

exports.importMnemonic = function({
    mnemonic,        // Uint8Array containing the mnemonic to import
    validate = true, // if true, validate mnemonic before storing (default: true)
    opts = {},       // options for keychain/keystore storage (iOS/macOS only)
                     // opts.service: keychain service name (default: "bare-signer-service")
                     // opts.account: keychain account name (default: "mnemonic")
                     // opts.access_control: biometric requirement
                     //   - "UserPresence": device passcode or biometrics (default)
                     //   - "BiometryAny": any enrolled biometric (Touch ID or Face ID)
                     //   - "BiometryCurrentSet": current enrolled biometrics only
} = {}) {
    if (!mnemonic || !(mnemonic instanceof Uint8Array)) {
        return Promise.reject(new Error('mnemonic must be a Uint8Array'));
    }

    if (validate) {
        const mnemonicStr = Buffer.from(mnemonic).toString('utf8');
        if (!bip39.validateMnemonic(mnemonicStr, wordlist)) {
            return Promise.reject(new Error('invalid mnemonic'));
        }
    }

    return binding.storeMnemonic(mnemonic.buffer, mnemonic.byteOffset, mnemonic.byteLength, opts);
}

class Signer {
    constructor({
        autoLockMs = 30000,  // auto-lock timeout in ms (default 30s), set to 0 to disable
        opts = {}            // keychain options reused for all calls
                             // opts.service: keychain service name (default: "bare-signer-service")
                             // opts.account: keychain account name (default: "mnemonic")
                             // opts.title: biometric prompt title (iOS/macOS only)
    } = {}) {
        this._autoLockMs = autoLockMs;
        this._opts = opts;
        this._mnemonic = null;
        this._autoLockTimer = null;
    }

    async _ensureUnlocked() {
        if (!this._mnemonic) {
            const mnemonicBytes = await binding.readMnemonic(this._opts);
            this._mnemonic = Buffer.from(mnemonicBytes);
        }
        this._resetAutoLockTimer();
    }

    _resetAutoLockTimer() {
        if (this._autoLockTimer) {
            clearTimeout(this._autoLockTimer);
            this._autoLockTimer = null;
        }
        if (this._autoLockMs > 0) {
            this._autoLockTimer = setTimeout(() => this.lock(), this._autoLockMs);
        }
    }

    lock() {
        if (this._autoLockTimer) {
            clearTimeout(this._autoLockTimer);
            this._autoLockTimer = null;
        }
        if (this._mnemonic) {
            this._mnemonic.fill(0);
            this._mnemonic = null;
        }
    }

    isUnlocked() {
        return this._mnemonic !== null;
    }

    async readMnemonic() {
        await this._ensureUnlocked();
        return new Uint8Array(this._mnemonic);
    }

    async sign({
        password = '',
        path = "m/44'/60'/0'/0/0",
        curve = 'secp256k1',
        data
    } = {}) {
        await this._ensureUnlocked();

        const seed = mnemonicToSeedSync(this._mnemonic.toString('utf8'), password);
        if (curve === 'ed25519') {
            const masterKey = HDKeyEd25519.fromMasterSeed(seed);
            const childKey = masterKey.derive(path);
            return ed25519.sign(data, childKey.privateKey);
        } else if (curve === 'secp256k1') {
            const masterKey = HDKey.fromMasterSeed(seed);
            const childKey = masterKey.derive(path);
            return secp256k1.sign(data, childKey.privateKey, { format: 'recovered' });
        } else {
            throw new Error(`Unsupported curve: ${curve}`);
        }
    }

    async getPublicKey({
        password = '',
        path = "m/44'/60'/0'/0/0",
        curve = 'secp256k1'
    } = {}) {
        await this._ensureUnlocked();

        const seed = mnemonicToSeedSync(this._mnemonic.toString('utf8'), password);
        if (curve === 'ed25519') {
            const masterKey = HDKeyEd25519.fromMasterSeed(seed);
            const childKey = masterKey.derive(path);
            return new Uint8Array(childKey.publicKey);
        } else if (curve === 'secp256k1') {
            const masterKey = HDKey.fromMasterSeed(seed);
            const childKey = masterKey.derive(path);
            return new Uint8Array(childKey.publicKey);
        } else {
            throw new Error(`Unsupported curve: ${curve}`);
        }
    }
}

exports.Signer = Signer;
