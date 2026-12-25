import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { IpHoverPreview } from '../../components/IpHoverPreview';

test('IpHoverPreview renders interactive IP trigger without leaving current screen', () => {
  const html = renderToStaticMarkup(
    React.createElement(IpHoverPreview, {
      ip: '198.51.100.42',
      onInspect: () => {},
    })
  );
  assert.match(html, /198\.51\.100\.42/);
  assert.match(html, /data-testid="entity-ip-btn"/);
});
