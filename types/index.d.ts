/**
 * @typedef {Object} SignOptions
 * @property {string} [mnemonic] - Mnemonic phrase (if undefined, read from keychain)
 * @property {string} [password=''] - BIP39 passphrase
 * @property {string} [path="m/44'/60'/0'/0/0"] - Derivation path
 * @property {'secp256k1'|'ed25519'} [curve='secp256k1'] - Curve to use
 * @property {Uint8Array} data - Data to sign
 * @property {KeychainOptions} [opts={}] - Keychain options
 */
/**
 * @typedef {Object} KeychainOptions
 * @property {string} [service] - Keychain service name
 * @property {string} [account] - Keychain account name
 * @property {string} [title] - Biometric prompt title
 * @property {'UserPresence'|'BiometryAny'|'BiometryCurrentSet'} [access_control] - Access control
 */
/**
 * Sign data with a derived key.
 * @param {SignOptions} options - Sign options
 * @returns {Promise<Uint8Array>} Signature
 */
export function sign({ mnemonic, password, path, curve, data, opts }?: SignOptions): Promise<Uint8Array>;
/**
 * Get the public key for a derivation path.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>} Public key
 */
export function getPublicKey({ mnemonic, password, path, curve, opts }?: any): Promise<Uint8Array>;
/**
 * Create a new mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>} Mnemonic bytes if returnMnemonic is true
 */
export function createMnemonic({ wordCount, returnMnemonic, storeMnemonic, opts }?: any): Promise<Uint8Array>;
/**
 * Delete stored mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function deleteMnemonic({ opts }?: any): Promise<void>;
/**
 * Read stored mnemonic.
 * @param {Object} options - Options
 * @returns {Promise<Uint8Array>}
 */
export function readMnemonic({ opts }?: any): Promise<Uint8Array>;
/**
 * Import a mnemonic to secure storage.
 * @param {Object} options - Options
 * @returns {Promise<void>}
 */
export function importMnemonic({ mnemonic, validate, opts }?: any): Promise<void>;
/**
 * Stateful signer with auto-lock support.
 */
export class Signer {
    /**
     * @param {Object} options - Options
     * @param {number} [options.autoLockMs=30000] - Auto-lock timeout in ms
     * @param {KeychainOptions} [options.opts={}] - Keychain options
     */
    constructor({ autoLockMs, opts }?: {
        autoLockMs?: number;
        opts?: KeychainOptions;
    });
    _autoLockMs: number;
    _opts: KeychainOptions;
    _mnemonic: any;
    _autoLockTimer: number;
    /** @private */
    private _ensureUnlocked;
    /** @private */
    private _resetAutoLockTimer;
    /**
     * Lock the signer and clear secret material.
     */
    lock(): void;
    /**
     * Check if the signer is unlocked.
     * @returns {boolean}
     */
    isUnlocked(): boolean;
    /**
     * Read the mnemonic.
     * @returns {Promise<Uint8Array>}
     */
    readMnemonic(): Promise<Uint8Array>;
    /**
     * Sign data.
     * @param {Object} options - Sign options
     * @returns {Promise<Uint8Array>}
     */
    sign({ password, path, curve, data }?: any): Promise<Uint8Array>;
    /**
     * Get public key.
     * @param {Object} options - Options
     * @returns {Promise<Uint8Array>}
     */
    getPublicKey({ password, path, curve }?: any): Promise<Uint8Array>;
}
export default Signer;
export type SignOptions = {
    /**
     * - Mnemonic phrase (if undefined, read from keychain)
     */
    mnemonic?: string;
    /**
     * - BIP39 passphrase
     */
    password?: string;
    /**
     * - Derivation path
     */
    path?: string;
    /**
     * - Curve to use
     */
    curve?: "secp256k1" | "ed25519";
    /**
     * - Data to sign
     */
    data: Uint8Array;
    /**
     * - Keychain options
     */
    opts?: KeychainOptions;
};
export type KeychainOptions = {
    /**
     * - Keychain service name
     */
    service?: string;
    /**
     * - Keychain account name
     */
    account?: string;
    /**
     * - Biometric prompt title
     */
    title?: string;
    /**
     * - Access control
     */
    access_control?: "UserPresence" | "BiometryAny" | "BiometryCurrentSet";
};
