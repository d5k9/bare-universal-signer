const binding = require('./binding')

exports.hello = binding.hello
exports.sign = function(mnemonic, password, path, curve, data) {
    // nmemonic, password, path & curve are strings
    // data is a Buffer
    console.log("sign", mnemonic, password, path, curve, data);
    return binding.sign(mnemonic, password, path, curve, data.buffer, data.byteOffset, data.byteLength);
}
