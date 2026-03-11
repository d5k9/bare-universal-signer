interface BindingOpts {
  name?: string;
  service?: string;
  title?: string;
  access_control?: string;
  requireBiometric?: boolean;
  allowDeviceCredential?: boolean;
  subtitle?: string;
  description?: string;
  cancel?: string;
}

interface Binding {
  storeData(buffer: ArrayBuffer, byteOffset: number, byteLength: number, opts?: BindingOpts): Promise<void>;
  readData(opts?: BindingOpts): Promise<ArrayBuffer>;
  deleteData(opts?: BindingOpts): Promise<void>;
}

declare const _default: Binding;
export default _default;
