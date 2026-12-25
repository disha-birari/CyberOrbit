import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AuthProvider } from '../../context/AuthContext';
import { LiveTrafficView } from '../../views/LiveTrafficView';

test('LiveTrafficView renders Pause Feed button for freezing live rows while reading', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(LiveTrafficView, {})
    )
  );
  assert.match(html, /Pause Feed/);
  assert.match(html, /Deep Packet Stream Inspector/);
});
