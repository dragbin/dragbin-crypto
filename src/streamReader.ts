export function copyStreamBytes(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer) ||
      ('resizable' in value.buffer && value.buffer.resizable)) {
    throw new TypeError('Stream chunks must be Uint8Array backed by fixed ArrayBuffer');
  }
  return new Uint8Array(value);
}

/** Keeps one upstream chunk, never the whole stream. Owned input copies are wiped. */
export class StreamReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private pending: Uint8Array = new Uint8Array();
  private offset = 0;
  private ended = false;
  disposed = false;

  constructor(source: ReadableStream<Uint8Array>) {
    if (!source || typeof source.getReader !== 'function') throw new TypeError('Expected a ReadableStream');
    this.reader = source.getReader();
  }

  async hasMore(): Promise<boolean> {
    while (this.offset === this.pending.length && !this.ended) {
      if (this.disposed) throw new Error('Stream was cancelled');
      this.pending.fill(0);
      this.pending = new Uint8Array();
      this.offset = 0;
      const next = await this.reader.read();
      if (this.disposed) throw new Error('Stream was cancelled');
      if (next.done) this.ended = true;
      else this.pending = copyStreamBytes(next.value);
    }
    return this.offset < this.pending.length;
  }

  async read(length: number, exact = false): Promise<Uint8Array> {
    const bytes = new Uint8Array(length);
    let written = 0;
    try {
      while (written < length && await this.hasMore()) {
        const count = Math.min(length - written, this.pending.length - this.offset);
        bytes.set(this.pending.subarray(this.offset, this.offset + count), written);
        this.pending.fill(0, this.offset, this.offset + count);
        this.offset += count;
        written += count;
      }
      if (exact && written !== length) throw new Error('Invalid encrypted file: incomplete stream');
      return bytes.subarray(0, written);
    } catch (error) { bytes.fill(0); throw error; }
  }

  async dispose(reason?: unknown): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    this.pending.fill(0);
    this.pending = new Uint8Array();
    this.offset = 0;
    const cancellation = this.ended ? Promise.resolve() : this.reader.cancel(reason);
    // cancel settles pending reads synchronously; a slow cancel hook must not retain the lock.
    this.reader.releaseLock();
    try { await cancellation; }
    catch { /* Preserve the original failure if upstream cancellation fails. */ }
  }
}
