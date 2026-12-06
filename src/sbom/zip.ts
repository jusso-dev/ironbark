import { inflateRawSync } from 'node:zlib';

const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LFH_SIGNATURE = 0x04034b50;

const MAX_ZIP_ENTRIES = 500;
const MAX_ENTRY_BYTES = 15 * 1024 * 1024; // 15 MB matches Ironbark's max SBOM payload limit
const MAX_TOTAL_BYTES = 50 * 1024 * 1024;

interface ZipEntry {
  name: string;
  content: Buffer;
}

/**
 * Extracts matching files from a standard ZIP archive using Node's built-in `node:zlib`
 * (zero third-party dependencies). Protects against zip bombs, excessive entry counts,
 * absolute paths, and path traversal segments.
 */
export function extractFilesFromZip(
  data: Uint8Array,
  predicate: (entryName: string) => boolean = () => true,
): ZipEntry[] {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length < 22) return [];

  const minOffset = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === EOCD_SIGNATURE && i + 22 + buf.readUInt16LE(i + 20) === buf.length) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) return [];

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset + cdSize > buf.length) return [];

  const results: ZipEntry[] = [];
  let cursor = cdOffset;
  let totalBytes = 0;
  const maxEntries = Math.min(totalEntries, MAX_ZIP_ENTRIES);

  for (let i = 0; i < maxEntries && cursor + 46 <= cdOffset + cdSize; i += 1) {
    if (buf.readUInt32LE(cursor) !== CD_SIGNATURE) break;
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const fileNameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const nameStart = cursor + 46;
    const rawName = buf.subarray(nameStart, nameStart + fileNameLen).toString('utf8').replace(/\\/g, '/');
    cursor = nameStart + fileNameLen + extraLen + commentLen;

    if (!rawName || rawName.endsWith('/') || rawName.startsWith('/') || rawName.split('/').includes('..')) continue;
    if (uncompressedSize > MAX_ENTRY_BYTES || compressedSize > MAX_ENTRY_BYTES) continue;
    if (!predicate(rawName)) continue;

    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== LFH_SIGNATURE) continue;
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) continue;

    const compressedSlice = buf.subarray(dataStart, dataEnd);
    let content: Buffer;
    if (compressionMethod === 0) {
      content = Buffer.from(compressedSlice);
    } else if (compressionMethod === 8) {
      try {
        content = inflateRawSync(compressedSlice, { maxOutputLength: MAX_ENTRY_BYTES });
      } catch {
        continue;
      }
    } else {
      continue;
    }

    totalBytes += content.length;
    if (totalBytes > MAX_TOTAL_BYTES) break;
    results.push({ name: rawName, content });
  }

  return results;
}
