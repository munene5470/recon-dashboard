import test from 'node:test';
import assert from 'node:assert/strict';
import { ScanManager } from './scanManager.js';

const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};

test('ScanManager starts no more than its configured concurrency and preserves queue order', async () => {
  const tasks = new Map();
  const started = [];
  const finished = [];
  const manager = new ScanManager({
    concurrency: 2,
    run(scan) {
      const task = deferred();
      tasks.set(scan.id, task);
      started.push(scan.id);
      return { promise: task.promise, cancel() {} };
    },
    onFinished(scan) { finished.push(scan.id); },
  });

  [1, 2, 3].forEach((id) => manager.enqueue({ id }));
  assert.deepEqual(started, [1, 2]);
  assert.equal(manager.queue.length, 1);

  tasks.get(2).resolve({ status: 'completed' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(started, [1, 2, 3]);

  tasks.get(1).resolve({ status: 'completed' });
  tasks.get(3).resolve({ status: 'completed' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(finished.sort(), [1, 2, 3]);
});

test('ScanManager can remove queued work and cancel active work', () => {
  let cancelCalls = 0;
  const manager = new ScanManager({
    concurrency: 1,
    run: () => ({ promise: new Promise(() => {}), cancel() { cancelCalls += 1; } }),
    onFinished() {},
  });

  manager.enqueue({ id: 1 });
  manager.enqueue({ id: 2 });
  assert.equal(manager.cancel(2), 'queued');
  assert.equal(manager.cancel(1), 'running');
  assert.equal(cancelCalls, 1);
  assert.equal(manager.cancel(3), 'missing');
});

test('ScanManager continues after a runner throws synchronously', async () => {
  const finished = [];
  const manager = new ScanManager({
    concurrency: 1,
    run(scan) {
      if (scan.id === 1) throw new Error('spawn failed');
      return { promise: Promise.resolve({ status: 'completed' }), cancel() {} };
    },
    onFinished(scan, result) { finished.push([scan.id, result.status]); },
  });

  manager.enqueue({ id: 1 });
  manager.enqueue({ id: 2 });
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(finished, [[1, 'failed'], [2, 'completed']]);
});
