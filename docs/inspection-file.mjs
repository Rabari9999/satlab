import {toBase64} from './bitcoin.mjs';

const maxFileBytes = 6_000_000;
const psbtMagic = [0x70, 0x73, 0x62, 0x74, 0xff];

export async function readInspectionFile(file) {
  if (file.size === 0 || file.size > maxFileBytes) {
    throw Error('Choose a non-empty file no larger than 6 MB.');
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (psbtMagic.every((byte, index) => byte === bytes[index])) {
    if (Math.ceil(bytes.length / 3) * 4 > maxFileBytes) throw Error('This PSBT is too large for the workbench.');
    return {format: 'psbt', serialized: toBase64(bytes)};
  }

  const serialized = new TextDecoder().decode(bytes).replace(/\s+/g, '');
  if (serialized.length > 0 && serialized.length % 2 === 0 && !/[^0-9a-f]/i.test(serialized)) {
    return {format: 'tx', serialized};
  }
  if (serialized.startsWith('cHNidP')) return {format: 'psbt', serialized};
  throw Error('Use transaction hex, a binary PSBT, or a Base64 PSBT file.');
}
