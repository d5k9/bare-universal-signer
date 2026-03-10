interface BindingOpts {
  name?: string;
  service?: string;
  title?: string;
  access_control?: string;
}

interface Binding {
  storeData(buffer: ArrayBuffer, byteOffset: number, byteLength: number, opts?: BindingOpts): Promise<void>;
  readData(opts?: BindingOpts): Promise<ArrayBuffer>;
  deleteData(opts?: BindingOpts): Promise<void>;
  sign(seed: ArrayBuffer, seedOffset: number, seedLength: number, data: ArrayBuffer, dataOffset: number, dataLength: number, curve: string): Promise<ArrayBuffer>;
  getPublicKey(seed: ArrayBuffer, seedOffset: number, seedLength: number, curve: string): Promise<ArrayBuffer>;
}

declare const _default: Binding;
export default _default;
