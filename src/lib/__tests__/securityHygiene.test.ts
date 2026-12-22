import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApiApp, isSafeRegexPattern, MAX_PCAP_UPLOAD_BYTES } from '../../../server';

test('1. isSafeRegexPattern rejects ReDoS nested quantifiers and invalid regexes', () => {
  assert.equal(isSafeRegexPattern('(a+)+').safe, false);
  assert.equal(isSafeRegexPattern('([a-z]+)*').safe, false);
  assert.equal(isSafeRegexPattern('.*foo.*bar').safe, false);
  assert.equal(isSafeRegexPattern('[unclosed').safe, false);
  assert.equal(isSafeRegexPattern('(union\\s+select|xp_cmdshell)').safe, true);
});

test('2. /api/ingest/pcap enforces 5 MiB upload limit and rejects malformed PCAP', async () => {
  const prevAuth = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';
  const app = createApiApp();
  try {
    const oversized = Buffer.alloc(MAX_PCAP_UPLOAD_BYTES + 1024, 0x41).toString('base64');
    const resBig = await request(app)
      .post('/api/ingest/pcap')
      .send({ filename: 'huge.pcap', contentBase64: oversized });
    assert.equal(resBig.status, 413);

    const resMalformed = await request(app)
      .post('/api/ingest/pcap')
      .send({ filename: 'bad.pcap', contentBase64: Buffer.from('not-a-pcap').toString('base64') });
    assert.equal(resMalformed.status, 400);
  } finally {
    if (prevAuth === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevAuth;
  }
});
