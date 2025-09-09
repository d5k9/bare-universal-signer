const binding = require('./binding')

exports.hello = binding.hello
exports.sign = function(mnemonic, password, path, curve, data) {
    // mnemonic, password, path & curve are strings
    // data is a Buffer
    return binding.sign(mnemonic, password, path, curve, data.buffer, data.byteOffset, data.byteLength);
}

exports.getPublicKey = function(mnemonic, password, path, curve) {
    // mnemonic, password, path & curve are strings
    // Returns a Buffer containing the public key
    return binding.getPublicKey(mnemonic, password, path, curve);
}

exports.createMnemonic = function(wordCount) {
    // wordCount is a number (12, 15, 18, 21, or 24)
    // Returns a string containing the mnemonic phrase
    return binding.createMnemonic(wordCount);
}
