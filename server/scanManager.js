export class ScanManager {
  constructor({ concurrency, run, onFinished }) {
    if (!Number.isInteger(concurrency) || concurrency < 1) {
      throw new TypeError('Scan concurrency must be a positive integer.');
    }

    this.concurrency = concurrency;
    this.run = run;
    this.onFinished = onFinished;
    this.queue = [];
    this.active = new Map();
  }

  enqueue(scan) {
    if (this.active.has(scan.id) || this.queue.some((queued) => queued.id === scan.id)) return;
    this.queue.push(scan);
    this.pump();
  }

  cancel(id) {
    const queuedIndex = this.queue.findIndex((scan) => scan.id === id);
    if (queuedIndex !== -1) {
      this.queue.splice(queuedIndex, 1);
      return 'queued';
    }

    const active = this.active.get(id);
    if (!active) return 'missing';
    active.cancel();
    return 'running';
  }

  pump() {
    while (this.active.size < this.concurrency && this.queue.length > 0) {
      const scan = this.queue.shift();
      let task;
      try {
        task = this.run(scan);
      } catch (error) {
        task = { promise: Promise.reject(error), cancel() {} };
      }

      this.active.set(scan.id, task);
      Promise.resolve(task.promise)
        .then(
          (result) => this.onFinished(scan, result),
          (error) => this.onFinished(scan, { status: 'failed', error: error.message }),
        )
        .finally(() => {
          this.active.delete(scan.id);
          this.pump();
        });
    }
  }
}
