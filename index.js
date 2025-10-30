const binding = require('./binding')

exports.sign = function({
    mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = "secp256k1",
    data,
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
} = {}) {
    var get_mnemonic_from_keystore = false;
    if (typeof(mnemonic) === 'undefined') {
        get_mnemonic_from_keystore = true;
        mnemonic = '';
    }

    // mnemonic, password, path & curve are strings
    // data is a Buffer
    return binding.sign(
        mnemonic, password, path, curve, data.buffer, data.byteOffset,
        data.byteLength, get_mnemonic_from_keystore, opts);
}

exports.getPublicKey = function({
    mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = "secp256k1",
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
} = {}) {
    var get_mnemonic_from_keystore = false;
    if (typeof(mnemonic) === 'undefined') {
        get_mnemonic_from_keystore = true;
        mnemonic = '';
    }

    try {
        // mnemonic, password, path & curve are strings
        // Returns a Buffer containing the public key
        let result = binding.getPublicKey(mnemonic, password, path, curve, get_mnemonic_from_keystore, opts);
        return Promise.resolve(result);
    } catch (e) {
        return Promise.reject(e);
    }
}

exports.createMnemonic = function({
    wordCount = 24,         // number of words in mnemonic: 12, 15, 18, 21, or 24
    returnMnemonic = false, // if true, function returns the mnemonic as a plain text
    storeMnemonic = true,   // if true, mnemonic is stored securely in the system keystore
    opts = {},              // options for keychain/keystore storage (iOS/macOS only)
                            // opts.service: keychain service name (default: "bare-signer-service")
                            // opts.account: keychain account name (default: "mnemonic")
                            // opts.access_control: biometric requirement
                            //   - "UserPresence": device passcode or biometrics (default)
                            //   - "BiometryAny": any enrolled biometric (Touch ID or Face ID)
                            //   - "BiometryCurrentSet": current enrolled biometrics only
} = {}) {
    try {
        let result = binding.createMnemonic(wordCount, returnMnemonic, storeMnemonic, opts);
        return Promise.resolve(result);
    } catch (e) {
        return Promise.reject(e);
    }
}

exports.deleteMnemonic = function({
    opts = {},  // options for keychain/keystore deletion (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
} = {}) {
    return binding.deleteMnemonic(opts);
}
