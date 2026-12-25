import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AuthProvider } from '../../context/AuthContext';
import { TimezoneProvider, formatTimestampWithMode } from '../../context/TimezoneContext';
import { TopHeader } from '../../components/TopHeader';

test('formatTimestampWithMode formats UTC cleanly and handles invalid/empty inputs', () => {
  const iso = '2026-12-25T18:30:45.000Z';
  assert.equal(formatTimestampWithMode(iso, 'utc', true), '2026-12-25 18:30:45 UTC');
  assert.equal(formatTimestampWithMode(iso, 'utc', false), '18:30:45 UTC');
  assert.equal(formatTimestampWithMode(null, 'utc'), '—');

  const localStr = formatTimestampWithMode(iso, 'local', true);
  assert.ok(localStr.length > 4);
  assert.doesNotMatch(localStr, /UTC$/);
});

test('TopHeader renders Local / UTC timezone toggle button', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(
        TimezoneProvider,
        null,
        React.createElement(TopHeader, {
          activeTab: 'overview',
          searchQuery: '',
          onSearchChange: () => {},
        })
      )
    )
  );
  assert.match(html, /Toggle Local and UTC timestamps/);
  assert.match(html, /LOCAL|UTC/);
});
