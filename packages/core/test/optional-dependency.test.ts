import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Copy, never symlink: Node must not resolve dependencies from the workspace.
// Use the freshly compiled test output so npm test cannot exercise a stale dist.
function isolatedCore(script: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'deny-core-optional-'));
  try {
    const pkg = join(dir, 'node_modules', 'deny-sh-integrations-core');
    mkdirSync(join(pkg, 'dist'), { recursive: true });
    writeFileSync(join(pkg, 'package.json'),
      readFileSync(new URL('../../package.json', import.meta.url)));
    copyFileSync(new URL('../src/index.js', import.meta.url), join(pkg, 'dist', 'index.js'));
    const result = spawnSync(process.execPath, ['--experimental-vm-modules', '--input-type=module', '-e', `
      import assert from 'node:assert/strict';
      import { createRequire } from 'node:module';
      const require = createRequire(import.meta.url);
      assert.throws(() => require.resolve('deny-sh/client'), { code: 'MODULE_NOT_FOUND' });
      globalThis.fetch = () => { throw new Error('unexpected network access'); };
      ${script}
    `], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 10_000,
      env: { ...process.env, NODE_OPTIONS: '', NODE_PATH: '' },
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('package import and decoy scan/check work without deny-sh installed', () => {
  isolatedCore(`
    const { createDecoyWatch, DenyDecoyLeakError } = await import('deny-sh-integrations-core');
    const value = 'sk_test_DECOY_optional_dependency';
    const watch = createDecoyWatch({ decoys: [{ value }], report: false });
    assert.equal(watch.scan(value).length, 1);
    assert.deepEqual(watch.scan('safe output'), []);
    assert.deepEqual(await watch.check('safe output'), []);
    await assert.rejects(watch.check(value), DenyDecoyLeakError);
    assert.throws(() => require.resolve('deny-sh/client'), { code: 'MODULE_NOT_FOUND' });
  `);
});

test('missing default vault dependency is actionable and retries on the second call', () => {
  isolatedCore(`
    const { readFileSync } = await import('node:fs');
    const { SourceTextModule, SyntheticModule } = await import('node:vm');
    const crypto = await import('node:crypto');
    // A VM import callback counts actual import attempts without Node's own
    // failed-resolution cache obscuring the application's retry behavior.
    let attempts = 0;
    const module = new SourceTextModule(readFileSync(
      'node_modules/deny-sh-integrations-core/dist/index.js', 'utf8'), {
      importModuleDynamically(specifier) {
        assert.equal(specifier, 'deny-sh/client');
        attempts++;
        throw Object.assign(new Error("Cannot find package 'deny-sh'"), {
          code: 'ERR_MODULE_NOT_FOUND',
        });
      },
    });
    await module.link((specifier) => {
      assert.equal(specifier, 'node:crypto');
      return new SyntheticModule(['createHash'], function () {
        this.setExport('createHash', crypto.createHash);
      });
    });
    await module.evaluate();
    const { createVaultResolver, DenyToolError } = module.namespace;
    const resolve = createVaultResolver({
      label: 'test', password: 'test-password',
      use: () => { assert.fail('missing dependency must not reach use()'); },
    });
    assert.equal(attempts, 0);
    for (let call = 1; call <= 2; call++) {
      await assert.rejects(resolve({}), (error) => {
        assert.ok(error instanceof DenyToolError);
        assert.equal(error.code, 'deny_missing_dependency');
        return true;
      });
      assert.equal(attempts, call, 'each call must retry the dynamic import');
    }
    // Also verify the real Node resolution path, not just the VM callback.
    const core = await import('deny-sh-integrations-core');
    const realResolve = core.createVaultResolver({
      label: 'test', password: 'test-password', use: () => ({}),
    });
    await assert.rejects(realResolve({}), (error) => {
      assert.ok(error instanceof core.DenyToolError);
      assert.equal(error.code, 'deny_missing_dependency');
      return true;
    });
  `);
});
