export type SigmaRuleHealth = 'HEALTHY' | 'FAILING_TEST' | 'STALE' | 'DISABLED';

export interface SigmaRuleTestCase {
  description: string;
  positiveEvent: Record<string, unknown>;
  negativeEvent: Record<string, unknown>;
  lastTestPassed?: boolean;
}

export interface SigmaRegistryEntry {
  id: string;
  title: string;
  level: 'critical' | 'high' | 'medium' | 'low';
  owner: string;
  lastFiredAt: string | null;
  healthStatus: SigmaRuleHealth;
  enabled: boolean;
  tags: string[];
  detection: {
    selection: Record<string, unknown>;
    condition: 'selection';
  };
  testCase: SigmaRuleTestCase;
}

export interface SigmaMatchResult {
  ruleId: string;
  ruleTitle: string;
  level: SigmaRegistryEntry['level'];
  owner: string;
  eventId: string;
  matchedAt: string;
}

function matchSingleField(rawValue: unknown, expected: unknown, modifiers: string[]): boolean {
  if (rawValue === undefined || rawValue === null) return false;

  if (Array.isArray(expected)) {
    return expected.some((candidate) => matchSingleField(rawValue, candidate, modifiers));
  }

  const actualStr = String(rawValue);
  const expectedStr = String(expected);

  if (modifiers.includes('re')) {
    try {
      return new RegExp(expectedStr, 'i').test(actualStr);
    } catch {
      return false;
    }
  }
  if (modifiers.includes('contains')) {
    return actualStr.toLowerCase().includes(expectedStr.toLowerCase());
  }
  if (modifiers.includes('startswith')) {
    return actualStr.toLowerCase().startsWith(expectedStr.toLowerCase());
  }
  if (modifiers.includes('endswith')) {
    return actualStr.toLowerCase().endsWith(expectedStr.toLowerCase());
  }

  if (typeof expected === 'number') {
    return Number(rawValue) === expected;
  }
  return actualStr.toLowerCase() === expectedStr.toLowerCase();
}

/**
 * Evaluates a Sigma rule's `detection.selection` (AND across keys, OR across array values,
 * supporting `|contains`, `|startswith`, `|endswith`, `|re` modifiers) against an event.
 */
export function evaluateSigmaRule(
  rule: SigmaRegistryEntry,
  event: Record<string, unknown>
): boolean {
  if (!rule.enabled) return false;
  const selection = rule.detection?.selection;
  if (!selection || typeof selection !== 'object') return false;

  for (const [rawKey, expected] of Object.entries(selection)) {
    const [fieldName, ...modifiers] = rawKey.split('|');
    const fieldVal = event[fieldName];
    if (!matchSingleField(fieldVal, expected, modifiers)) {
      return false;
    }
  }
  return true;
}

export function verifySigmaRuleTestCase(rule: SigmaRegistryEntry): SigmaRegistryEntry {
  if (!rule.enabled) {
    return {
      ...rule,
      healthStatus: 'DISABLED',
      testCase: { ...rule.testCase, lastTestPassed: true },
    };
  }
  const posOk = evaluateSigmaRule(rule, rule.testCase.positiveEvent);
  const negOk = !evaluateSigmaRule(rule, rule.testCase.negativeEvent);
  const passed = posOk && negOk;
  return {
    ...rule,
    healthStatus: passed ? 'HEALTHY' : 'FAILING_TEST',
    testCase: {
      ...rule.testCase,
      lastTestPassed: passed,
    },
  };
}

export function runSigmaRegistryAgainstEvents(
  registry: SigmaRegistryEntry[],
  events: Array<Record<string, unknown>>,
  nowIso = new Date().toISOString()
): {
  matches: SigmaMatchResult[];
  firedRuleIds: string[];
  updatedRegistry: SigmaRegistryEntry[];
} {
  const matches: SigmaMatchResult[] = [];
  const firedSet = new Set<string>();

  const verifiedRegistry = registry.map(verifySigmaRuleTestCase);

  for (const ev of events) {
    const eventId = String(ev.id || ev.event_id || `ev-${matches.length + 1}`);
    for (const rule of verifiedRegistry) {
      if (evaluateSigmaRule(rule, ev)) {
        firedSet.add(rule.id);
        matches.push({
          ruleId: rule.id,
          ruleTitle: rule.title,
          level: rule.level,
          owner: rule.owner,
          eventId,
          matchedAt: nowIso,
        });
      }
    }
  }

  const updatedRegistry = verifiedRegistry.map((rule) =>
    firedSet.has(rule.id) ? { ...rule, lastFiredAt: nowIso } : rule
  );

  return {
    matches,
    firedRuleIds: Array.from(firedSet),
    updatedRegistry,
  };
}

export function createDefaultSigmaRegistry(): SigmaRegistryEntry[] {
  const seed: SigmaRegistryEntry[] = [
    {
      id: 'SIGMA-AUTH-001',
      title: 'SSH Brute Force Authentication Failure',
      level: 'high',
      owner: 'secops-detection@cyberorbit.sec',
      lastFiredAt: null,
      healthStatus: 'HEALTHY',
      enabled: true,
      tags: ['attack.credential_access', 'attack.t1110'],
      detection: {
        selection: {
          destination_port: 22,
          'event_type|contains': ['ssh_auth_failure', 'failed_password', 'auth_failure'],
        },
        condition: 'selection',
      },
      testCase: {
        description: 'Matches SSH auth failure on port 22; ignores normal HTTPS traffic on 443',
        positiveEvent: { id: 'tc-ssh-pos', destination_port: 22, event_type: 'ssh_auth_failure', protocol: 'TCP' },
        negativeEvent: { id: 'tc-ssh-neg', destination_port: 443, event_type: 'tls_handshake', protocol: 'TCP' },
      },
    },
    {
      id: 'SIGMA-WEB-002',
      title: 'SQL Injection URI / Payload Signature',
      level: 'critical',
      owner: 'appsec-team@cyberorbit.sec',
      lastFiredAt: null,
      healthStatus: 'HEALTHY',
      enabled: true,
      tags: ['attack.initial_access', 'attack.t1190'],
      detection: {
        selection: {
          'payload|re': "(union\\s+select|'\\s*or\\s*'1'='1|sleep\\(\\d+\\))",
        },
        condition: 'selection',
      },
      testCase: {
        description: 'Matches SQLi payload; ignores benign search query',
        positiveEvent: { id: 'tc-sqli-pos', payload: "GET /search?q=1' OR '1'='1 HTTP/1.1" },
        negativeEvent: { id: 'tc-sqli-neg', payload: 'GET /search?q=cyberorbit+docs HTTP/1.1' },
      },
    },
    {
      id: 'SIGMA-DNS-003',
      title: 'Suspicious High-Entropy / Tunneling DNS Query',
      level: 'medium',
      owner: 'netsec-team@cyberorbit.sec',
      lastFiredAt: null,
      healthStatus: 'HEALTHY',
      enabled: true,
      tags: ['attack.exfiltration', 'attack.t1071.004'],
      detection: {
        selection: {
          destination_port: 53,
          'query|contains': ['.tunnel.', '.dga.', 'nxdomain-exfil'],
        },
        condition: 'selection',
      },
      testCase: {
        description: 'Matches tunneling domain on port 53; ignores normal DNS lookup',
        positiveEvent: { id: 'tc-dns-pos', destination_port: 53, query: 'a9f8c2.tunnel.evil.example' },
        negativeEvent: { id: 'tc-dns-neg', destination_port: 53, query: 'api.github.com' },
      },
    },
  ];

  return seed.map(verifySigmaRuleTestCase);
}
