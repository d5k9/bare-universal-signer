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
                // opts.title: biometric prompt title (iOS/macOS only)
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
        data.byteLength, get_mnemonic_from_keystore, opts)
        .then(arrayBuffer => new Uint8Array(arrayBuffer));
}

exports.getPublicKey = function({
    mnemonic, // if mnemonic is undefined, we get the mnemonic from the secure keystore
    password = '',
    path = "m/44'/60'/0'/0/0",
    curve = "secp256k1",
    opts = {},  // options for keychain/keystore retrieval (iOS/macOS only)
                // opts.service: keychain service name (default: "bare-signer-service")
                // opts.account: keychain account name (default: "mnemonic")
                // opts.title: biometric prompt title (iOS/macOS only)
} = {}) {
    var get_mnemonic_from_keystore = false;
    if (typeof(mnemonic) === 'undefined') {
        get_mnemonic_from_keystore = true;
        mnemonic = '';
    }

    // mnemonic, password, path & curve are strings
    return binding.getPublicKey(mnemonic, password, path, curve, get_mnemonic_from_keystore, opts)
        .then(arrayBuffer => new Uint8Array(arrayBuffer));
}

exports.createMnemonic = function({
    wordCount = 24,         // number of words in mnemonic: 12, 15, 18, 21, or 24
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
    try {
        let result = binding.createMnemonic(wordCount, returnMnemonic, storeMnemonic, opts);
        return Promise.resolve(new Uint8Array(result));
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
    mnemonic,       // Uint8Array containing the mnemonic to import
    validate = true,  // if true, validate mnemonic before storing (default: true)
    opts = {},      // options for keychain/keystore storage (iOS/macOS only)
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
    return binding.importMnemonic(mnemonic.buffer, mnemonic.byteOffset, mnemonic.byteLength, validate, opts);
}
