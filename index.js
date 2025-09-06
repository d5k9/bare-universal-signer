const binding = require('./binding')

exports.hello = binding.hello
exports.sign = function(mnemonic, password, path, curve, data) {
    // mnemonic, password, path & curve are strings
    // data is a Buffer
    return binding.sign(mnemonic, password, path, curve, data.buffer, data.byteOffset, data.byteLength);
}
