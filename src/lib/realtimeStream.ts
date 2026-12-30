import { SupabaseClient } from '@supabase/supabase-js';

export type RealtimeConnectionState =
  | 'loading'
  | 'connected'
  | 'reconnecting'
  | 'offline'
  | 'stale'
  | 'error';

export type RealtimeOperation = 'INSERT' | 'UPDATE' | 'DELETE';

export interface RealtimePayload<Row = Record<string, any>> {
  eventType: RealtimeOperation;
  new: Row;
  old: Partial<Row>;
}

export interface RealtimeChannelLike {
  on: (
    type: 'postgres_changes',
    filter: {
      event: RealtimeOperation | '*';
      schema: string;
      table: string;
      filter?: string;
    },
    callback: (payload: RealtimePayload<any>) => void
  ) => RealtimeChannelLike;
  subscribe: (
    callback?: (status: string, err?: Error) => void
  ) => RealtimeChannelLike;
  unsubscribe?: () => Promise<unknown> | unknown;
}

export interface SupabaseQueryBuilderLike {
  select: (columns?: string, options?: { count?: 'exact' | 'planned' | 'estimated'; head?: boolean }) => any;
  insert?: (values: any) => any;
  update?: (values: any) => any;
}

export interface SupabaseClientLike {
  from: (table: string) => any;
  rpc?: (fn: string, params?: Record<string, any>) => any;
  channel(name: string): RealtimeChannelLike;
  removeChannel(channel: any): Promise<unknown> | unknown;
  auth?: {
    getSession?: () => Promise<{ data: { session: unknown | null }; error?: unknown }>;
    onAuthStateChange?: (
      callback: (event: string, session: unknown) => void
    ) => { data: { subscription: { unsubscribe: () => void } } };
  };
}

export interface RealtimeSnapshot<T> {
  items: T[];
  loading: boolean;
  connected: boolean;
  reconnecting: boolean;
  offline: boolean;
  stale: boolean;
  error: string | null;
  connectionState: RealtimeConnectionState;
  lastSyncedAt: string | null;
  pendingNewCount: number;
  totalCount: number | null;
  page: number;
  pageSize: number;
  hasMore: boolean;
}

export interface RealtimeControllerConfig<T, F = undefined> {
  client: SupabaseClient | SupabaseClientLike | null;
  table: string;
  orderBy: string;
  ascending?: boolean;
  resyncColumn?: string;
  page?: number;
  pageSize?: number;
  maxPageSize?: number;
  events?: RealtimeOperation[];
  serverFilter?: string;
  filters?: F;
  normalize: (row: Record<string, any>) => T;
  getId: (item: T) => string;
  getTimestamp?: (item: T) => string | null | undefined;
  matchesFilter?: (item: T, filters?: F) => boolean;
  applyQueryFilters?: (query: any, filters?: F) => any;
  onAuthReset?: boolean;
  reconnectBaseDelayMs?: number;
  maxReconnectAttempts?: number;
  channelPrefix?: string;
}

let channelSequence = 0;

export function isNavigatorOffline(): boolean {
  return typeof navigator !== 'undefined' && navigator.onLine === false;
}

export function classifySupabaseError(err: unknown): {
  message: string;
  isOffline: boolean;
  isPermissionError: boolean;
} {
  const rawMessage =
    err instanceof Error
      ? err.message
      : typeof err === 'object' && err !== null && 'message' in err
      ? String((err as { message: unknown }).message)
      : String(err || 'Unknown database error');

  const code =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code: unknown }).code)
      : '';

  const lower = rawMessage.toLowerCase();

  const isPermissionError =
    code === '42501' ||
    code === 'PGRST301' ||
    lower.includes('permission denied') ||
    lower.includes('row-level security') ||
    lower.includes('jwt') ||
    lower.includes('unauthorized') ||
    lower.includes('not authorized');

  const isOffline =
    isNavigatorOffline() ||
    lower.includes('failed to fetch') ||
    lower.includes('networkerror') ||
    lower.includes('network request failed') ||
    lower.includes('err_name_not_resolved') ||
    lower.includes('getaddrinfo') ||
    lower.includes('enotfound') ||
    lower.includes('econnrefused') ||
    lower.includes('fetch failed');

  const message = isPermissionError
    ? `Access denied by RLS policy: ${rawMessage}`
    : rawMessage;

  return { message, isOffline, isPermissionError };
}

function compareTimestampDesc(a?: string | null, b?: string | null): number {
  const ta = a ? Date.parse(a) : NaN;
  const tb = b ? Date.parse(b) : NaN;
  if (Number.isNaN(ta) && Number.isNaN(tb)) return 0;
  if (Number.isNaN(ta)) return 1;
  if (Number.isNaN(tb)) return -1;
  return tb - ta;
}

export function mergeBoundedRecords<T, F>(params: {
  current: T[];
  incoming: T[];
  eventType: 'INITIAL' | 'RESYNC' | RealtimeOperation;
  page: number;
  pageSize: number;
  ascending: boolean;
  getId: (item: T) => string;
  getTimestamp?: (item: T) => string | null | undefined;
  matchesFilter?: (item: T, filters?: F) => boolean;
  filters?: F;
  knownIds: Set<string>;
}): {
  items: T[];
  newUnseenForOtherPages: number;
} {
  const {
    current,
    incoming,
    eventType,
    page,
    pageSize,
    ascending,
    getId,
    getTimestamp,
    matchesFilter,
    filters,
    knownIds,
  } = params;

  const doesMatch = (item: T) => (matchesFilter ? matchesFilter(item, filters) : true);
  const sortItems = (list: T[]) => {
    if (!getTimestamp) return list;
    return [...list].sort((a, b) => {
      const cmp = compareTimestampDesc(getTimestamp(a), getTimestamp(b));
      return ascending ? -cmp : cmp;
    });
  };

  if (eventType === 'INITIAL') {
    const dedup = new Map<string, T>();
    for (const item of incoming) {
      const id = getId(item);
      knownIds.add(id);
      if (doesMatch(item)) {
        dedup.set(id, item);
      }
    }
    const sorted = sortItems(Array.from(dedup.values()));
    return {
      items: sorted.slice(0, pageSize),
      newUnseenForOtherPages: 0,
    };
  }

  if (eventType === 'DELETE') {
    const removeIds = new Set(incoming.map(getId));
    for (const id of removeIds) {
      knownIds.delete(id);
    }
    return {
      items: current.filter((item) => !removeIds.has(getId(item))),
      newUnseenForOtherPages: 0,
    };
  }

  let nextMap = new Map<string, T>();
  for (const item of current) {
    nextMap.set(getId(item), item);
  }

  let newUnseenForOtherPages = 0;

  for (const item of incoming) {
    const id = getId(item);
    const matches = doesMatch(item);
    const existsInCurrentPage = nextMap.has(id);
    const alreadyKnown = knownIds.has(id);

    if (eventType === 'UPDATE') {
      if (existsInCurrentPage) {
        if (matches) {
          nextMap.set(id, item);
        } else {
          nextMap.delete(id);
        }
      } else if (page === 1 && matches) {
        nextMap.set(id, item);
      }
      knownIds.add(id);
      continue;
    }

    // INSERT or RESYNC
    if (!matches) {
      if (existsInCurrentPage) {
        nextMap.delete(id);
      }
      continue;
    }

    if (page === 1) {
      nextMap.set(id, item);
      knownIds.add(id);
    } else {
      if (existsInCurrentPage) {
        nextMap.set(id, item);
      } else if (!alreadyKnown && eventType === 'INSERT') {
        newUnseenForOtherPages += 1;
      }
      knownIds.add(id);
    }
  }

  const mergedList = sortItems(Array.from(nextMap.values()));
  return {
    items: page === 1 ? mergedList.slice(0, pageSize) : mergedList,
    newUnseenForOtherPages,
  };
}

export class RealtimeTableController<T, F = undefined> {
  private config: RealtimeControllerConfig<T, F>;
  private listeners = new Set<(snapshot: RealtimeSnapshot<T>) => void>();
  private snapshot: RealtimeSnapshot<T>;

  private disposed = false;
  private channel: RealtimeChannelLike | null = null;
  private authUnsubscribe: (() => void) | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private onlineHandler: (() => void) | null = null;
  private offlineHandler: (() => void) | null = null;

  private isInitialLoading = false;
  private fetchGeneration = 0;
  private pendingBuffer: Array<{ eventType: RealtimeOperation; item: T }> = [];
  private knownIds = new Set<string>();
  private hasLoadedOnce = false;
  private wasDisconnected = false;
  private channelStatus: 'INIT' | 'SUBSCRIBED' | 'DISCONNECTED' = 'INIT';
  private reconnectAttempts = 0;
  private watermark: string | null = null;
  private instanceId: string;

  constructor(config: RealtimeControllerConfig<T, F>) {
    this.config = config;
    channelSequence += 1;
    this.instanceId = `${channelSequence}`;

    const page = Math.max(1, config.page ?? 1);
    const maxPageSize = config.maxPageSize ?? 200;
    const pageSize = Math.min(maxPageSize, Math.max(1, config.pageSize ?? 50));

    this.snapshot = {
      items: [],
      loading: Boolean(config.client),
      connected: false,
      reconnecting: false,
      offline: !config.client || isNavigatorOffline(),
      stale: false,
      error: config.client ? null : 'Supabase client is not configured (offline mode).',
      connectionState: config.client
        ? isNavigatorOffline()
          ? 'offline'
          : 'loading'
        : 'offline',
      lastSyncedAt: null,
      pendingNewCount: 0,
      totalCount: null,
      page,
      pageSize,
      hasMore: false,
    };
  }

  public getSnapshot(): RealtimeSnapshot<T> {
    return this.snapshot;
  }

  public subscribeListener(listener: (snapshot: RealtimeSnapshot<T>) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(partial: Partial<RealtimeSnapshot<T>>): void {
    if (this.disposed) return;
    const nextState: RealtimeSnapshot<T> = {
      ...this.snapshot,
      ...partial,
    };

    // Derive boolean flags consistently from connectionState
    const cs = nextState.connectionState;
    nextState.loading = cs === 'loading';
    nextState.connected = cs === 'connected';
    nextState.reconnecting = cs === 'reconnecting';
    nextState.offline = cs === 'offline';
    nextState.stale =
      partial.stale !== undefined
        ? partial.stale
        : this.hasLoadedOnce && (cs === 'offline' || cs === 'reconnecting' || cs === 'stale' || cs === 'error');

    this.snapshot = nextState;
    for (const listener of this.listeners) {
      listener(this.snapshot);
    }
  }

  public start(): void {
    if (this.disposed) return;

    this.attachBrowserConnectivityListeners();
    this.attachAuthListener();

    if (!this.config.client) {
      this.emit({
        connectionState: 'offline',
        error: 'Supabase client is not configured.',
        stale: this.hasLoadedOnce,
      });
      return;
    }

    if (isNavigatorOffline()) {
      this.wasDisconnected = true;
      this.emit({
        connectionState: 'offline',
        error: 'Network connection is offline.',
        stale: this.hasLoadedOnce,
      });
    }

    // Subscribe first with buffering active so events during initial fetch are never missed
    this.setupSubscription();
    void this.fetchPage({ reason: 'initial' });
  }

  public async reload(): Promise<void> {
    if (this.disposed) return;
    this.reconnectAttempts = 0;
    if (!this.config.client) {
      this.emit({
        connectionState: 'offline',
        error: 'Supabase client is not configured.',
      });
      return;
    }

    if (!this.channel) {
      this.setupSubscription();
    }
    await this.fetchPage({ reason: 'initial' });
  }

  public updateOptions(next: Partial<Pick<RealtimeControllerConfig<T, F>, 'page' | 'pageSize' | 'filters'>>): void {
    if (this.disposed) return;
    const nextPage = Math.max(1, next.page ?? this.snapshot.page);
    const maxPageSize = this.config.maxPageSize ?? 200;
    const nextPageSize = Math.min(maxPageSize, Math.max(1, next.pageSize ?? this.snapshot.pageSize));
    const filtersChanged = next.filters !== this.config.filters;
    const pageChanged = nextPage !== this.snapshot.page || nextPageSize !== this.snapshot.pageSize;

    this.config.filters = next.filters;
    if (!filtersChanged && !pageChanged) return;

    this.emit({
      page: nextPage,
      pageSize: nextPageSize,
      pendingNewCount: nextPage === 1 ? 0 : this.snapshot.pendingNewCount,
    });

    void this.fetchPage({ reason: 'filter_or_page_change' });
  }

  public applyLocalMutation(updater: (prev: T[]) => T[]): void {
    if (this.disposed) return;
    const nextItems = updater(this.snapshot.items);
    this.emit({ items: nextItems });
  }

  private updateWatermarkFromItems(items: T[]): void {
    const getTs = this.config.getTimestamp;
    if (!getTs) return;

    for (const item of items) {
      const ts = getTs(item);
      if (!ts) continue;
      if (!this.watermark || compareTimestampDesc(ts, this.watermark) < 0) {
        this.watermark = ts;
      }
    }
  }

  private buildFilteredQuery(includeCount: boolean) {
    const client = this.config.client!;
    const selectOpts = includeCount ? { count: 'exact' as const } : undefined;
    let query = client.from(this.config.table).select('*', selectOpts);
    if (this.config.applyQueryFilters) {
      query = this.config.applyQueryFilters(query, this.config.filters);
    }
    return query;
  }

  private async fetchPage(opts: { reason: 'initial' | 'filter_or_page_change' | 'resync' }): Promise<void> {
    if (this.disposed || !this.config.client) return;

    const generation = ++this.fetchGeneration;
    const isInitial = opts.reason === 'initial' || opts.reason === 'filter_or_page_change';

    if (isInitial) {
      this.isInitialLoading = true;
      this.pendingBuffer = [];
      this.emit({
        connectionState: this.hasLoadedOnce ? 'reconnecting' : 'loading',
        error: null,
      });
    }

    try {
      const page = this.snapshot.page;
      const pageSize = this.snapshot.pageSize;
      const from = (page - 1) * pageSize;
      const to = from + pageSize - 1;

      const query = this.buildFilteredQuery(true)
        .order(this.config.orderBy, { ascending: Boolean(this.config.ascending) })
        .range(from, to);

      const res = await query;
      if (this.disposed || generation !== this.fetchGeneration) return;

      if (res.error) {
        throw res.error;
      }

      const rawRows: Record<string, any>[] = Array.isArray(res.data) ? res.data : [];
      const normalizedRows = rawRows.map((r) => this.config.normalize(r));

      this.knownIds.clear();
      const initialMerged = mergeBoundedRecords({
        current: [],
        incoming: normalizedRows,
        eventType: 'INITIAL',
        page,
        pageSize,
        ascending: Boolean(this.config.ascending),
        getId: this.config.getId,
        getTimestamp: this.config.getTimestamp,
        matchesFilter: this.config.matchesFilter,
        filters: this.config.filters,
        knownIds: this.knownIds,
      });

      let finalItems = initialMerged.items;
      let extraNewCount = 0;

      // Drain realtime events captured during the initial fetch window
      if (this.pendingBuffer.length > 0) {
        const buffered = [...this.pendingBuffer];
        this.pendingBuffer = [];
        for (const ev of buffered) {
          const drained = mergeBoundedRecords({
            current: finalItems,
            incoming: [ev.item],
            eventType: ev.eventType,
            page,
            pageSize,
            ascending: Boolean(this.config.ascending),
            getId: this.config.getId,
            getTimestamp: this.config.getTimestamp,
            matchesFilter: this.config.matchesFilter,
            filters: this.config.filters,
            knownIds: this.knownIds,
          });
          finalItems = drained.items;
          extraNewCount += drained.newUnseenForOtherPages;
        }
      }

      this.isInitialLoading = false;
      this.hasLoadedOnce = true;
      this.wasDisconnected = false;
      this.updateWatermarkFromItems(finalItems);

      const totalCount = typeof res.count === 'number' ? res.count : null;
      const hasMore =
        totalCount !== null ? from + finalItems.length < totalCount : rawRows.length === pageSize;

      const nextConnectionState: RealtimeConnectionState = isNavigatorOffline()
        ? 'offline'
        : this.channelStatus === 'DISCONNECTED'
        ? 'reconnecting'
        : 'connected';

      this.emit({
        items: finalItems,
        connectionState: nextConnectionState,
        stale: nextConnectionState === 'offline' || nextConnectionState === 'reconnecting',
        error: null,
        lastSyncedAt: new Date().toISOString(),
        totalCount,
        hasMore,
        pendingNewCount: page === 1 ? 0 : extraNewCount,
      });
    } catch (err) {
      if (this.disposed || generation !== this.fetchGeneration) return;
      this.isInitialLoading = false;
      this.pendingBuffer = [];
      const classified = classifySupabaseError(err);

      this.emit({
        connectionState: classified.isOffline ? 'offline' : 'error',
        error: classified.message,
        stale: this.hasLoadedOnce,
      });
    }
  }

  private async resyncMissedChanges(): Promise<void> {
    if (this.disposed || !this.config.client) return;

    // If initial load never succeeded yet, run the normal bounded page fetch
    if (!this.hasLoadedOnce) {
      await this.fetchPage({ reason: 'initial' });
      return;
    }

    const generation = ++this.fetchGeneration;
    this.emit({
      connectionState: 'reconnecting',
      stale: true,
    });

    try {
      const page = this.snapshot.page;
      const pageSize = this.snapshot.pageSize;
      const resyncCol = this.config.resyncColumn || this.config.orderBy;

      let query = this.buildFilteredQuery(false);
      if (this.watermark) {
        // Subtract 2s overlap to avoid boundary misses on equal timestamps
        const parsed = Date.parse(this.watermark);
        const boundedCursor = Number.isNaN(parsed)
          ? this.watermark
          : new Date(parsed - 2000).toISOString();
        query = query.gte(resyncCol, boundedCursor);
      }

      const res = await query
        .order(this.config.orderBy, { ascending: Boolean(this.config.ascending) })
        .limit(pageSize);

      if (this.disposed || generation !== this.fetchGeneration) return;
      if (res.error) throw res.error;

      const rows: Record<string, any>[] = Array.isArray(res.data) ? res.data : [];
      const normalized = rows.map((r) => this.config.normalize(r));

      const merged = mergeBoundedRecords({
        current: this.snapshot.items,
        incoming: normalized,
        eventType: 'RESYNC',
        page,
        pageSize,
        ascending: Boolean(this.config.ascending),
        getId: this.config.getId,
        getTimestamp: this.config.getTimestamp,
        matchesFilter: this.config.matchesFilter,
        filters: this.config.filters,
        knownIds: this.knownIds,
      });

      this.wasDisconnected = false;
      this.updateWatermarkFromItems(merged.items);

      this.emit({
        items: merged.items,
        connectionState: 'connected',
        stale: false,
        error: null,
        lastSyncedAt: new Date().toISOString(),
        pendingNewCount: this.snapshot.pendingNewCount + merged.newUnseenForOtherPages,
      });
    } catch (err) {
      if (this.disposed || generation !== this.fetchGeneration) return;
      const classified = classifySupabaseError(err);
      this.emit({
        connectionState: classified.isOffline ? 'offline' : 'error',
        error: classified.message,
        stale: true,
      });
    }
  }

  private setupSubscription(): void {
    const client = this.config.client;
    if (!client || this.disposed) return;

    this.teardownChannel();

    const prefix = this.config.channelPrefix || `realtime:${this.config.table}`;
    const channelName = `${prefix}:${this.instanceId}`;
    const events: RealtimeOperation[] = this.config.events ?? ['INSERT', 'UPDATE'];

    let ch = client.channel(channelName);

    for (const eventType of events) {
      ch = ch.on(
        'postgres_changes',
        {
          event: eventType,
          schema: 'public',
          table: this.config.table,
          ...(this.config.serverFilter ? { filter: this.config.serverFilter } : {}),
        },
        (payload) => {
          this.handleRealtimePayload(eventType, payload);
        }
      );
    }

    this.channel = ch;

    ch.subscribe((status, err) => {
      if (this.disposed || this.channel !== ch) return;

      if (status === 'SUBSCRIBED') {
        this.channelStatus = 'SUBSCRIBED';
        this.clearReconnectTimer();
        this.reconnectAttempts = 0;

        if (this.wasDisconnected) {
          void this.resyncMissedChanges();
        } else if (!this.isInitialLoading) {
          this.emit({
            connectionState: this.snapshot.error ? 'error' : 'connected',
            stale: Boolean(this.snapshot.error && this.hasLoadedOnce),
          });
        }
        return;
      }

      if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
        this.channelStatus = 'DISCONNECTED';
        this.wasDisconnected = true;
        const msg = err?.message || `Realtime subscription ${status.toLowerCase()} on ${this.config.table}`;
        this.scheduleReconnect(msg);
        return;
      }

      if (status === 'CLOSED') {
        this.channelStatus = 'DISCONNECTED';
        this.wasDisconnected = true;
        if (!isNavigatorOffline()) {
          this.scheduleReconnect(`Realtime channel closed on ${this.config.table}`);
        } else {
          this.emit({
            connectionState: 'offline',
            stale: this.hasLoadedOnce,
            error: 'Network connection is offline.',
          });
        }
      }
    });
  }

  private handleRealtimePayload(eventType: RealtimeOperation, payload: RealtimePayload<any>): void {
    if (this.disposed) return;

    const rawRow = eventType === 'DELETE' ? payload.old : payload.new;
    if (!rawRow || typeof rawRow !== 'object') return;

    const normalized = this.config.normalize(rawRow);
    const id = this.config.getId(normalized);
    const wasAlreadyKnown = this.knownIds.has(id);

    if (this.isInitialLoading) {
      this.pendingBuffer.push({ eventType, item: normalized });
      return;
    }

    const merged = mergeBoundedRecords({
      current: this.snapshot.items,
      incoming: [normalized],
      eventType,
      page: this.snapshot.page,
      pageSize: this.snapshot.pageSize,
      ascending: Boolean(this.config.ascending),
      getId: this.config.getId,
      getTimestamp: this.config.getTimestamp,
      matchesFilter: this.config.matchesFilter,
      filters: this.config.filters,
      knownIds: this.knownIds,
    });

    this.updateWatermarkFromItems([normalized]);

    const matches = this.config.matchesFilter
      ? this.config.matchesFilter(normalized, this.config.filters)
      : true;
    const isNewMatchingInsert = eventType === 'INSERT' && !wasAlreadyKnown && matches;

    const nextTotal =
      typeof this.snapshot.totalCount === 'number' && isNewMatchingInsert
        ? this.snapshot.totalCount + 1
        : this.snapshot.totalCount;

    this.emit({
      items: merged.items,
      lastSyncedAt: new Date().toISOString(),
      pendingNewCount: this.snapshot.pendingNewCount + merged.newUnseenForOtherPages,
      totalCount: nextTotal,
    });
  }

  private scheduleReconnect(reason: string): void {
    if (this.disposed) return;

    if (isNavigatorOffline()) {
      this.emit({
        connectionState: 'offline',
        stale: this.hasLoadedOnce,
        error: reason,
      });
      return;
    }

    const maxAttempts = this.config.maxReconnectAttempts ?? 5;
    if (this.reconnectAttempts >= maxAttempts) {
      this.emit({
        connectionState: 'error',
        stale: this.hasLoadedOnce,
        error: reason,
      });
      return;
    }

    const baseDelay = this.config.reconnectBaseDelayMs ?? 1000;
    const delay = Math.min(30000, baseDelay * Math.pow(2, this.reconnectAttempts));
    this.reconnectAttempts += 1;

    this.emit({
      connectionState: 'reconnecting',
      stale: this.hasLoadedOnce,
      error: reason,
    });

    this.clearReconnectTimer();
    this.reconnectTimer = setTimeout(() => {
      if (this.disposed) return;
      this.setupSubscription();
    }, delay);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private teardownChannel(): void {
    if (this.channel && this.config.client) {
      const ch = this.channel;
      this.channel = null;
      try {
        void (this.config.client as SupabaseClientLike).removeChannel(ch);
      } catch {
        // Ignore cleanup errors during unmount
      }
    }
  }

  private attachBrowserConnectivityListeners(): void {
    if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return;

    this.offlineHandler = () => {
      if (this.disposed) return;
      this.wasDisconnected = true;
      this.clearReconnectTimer();
      this.emit({
        connectionState: 'offline',
        stale: this.hasLoadedOnce,
        error: 'Browser network is offline.',
      });
    };

    this.onlineHandler = () => {
      if (this.disposed) return;
      this.reconnectAttempts = 0;
      this.wasDisconnected = true;
      this.emit({
        connectionState: 'reconnecting',
        stale: this.hasLoadedOnce,
        error: null,
      });
      this.setupSubscription();
      if (!this.hasLoadedOnce) {
        void this.fetchPage({ reason: 'initial' });
      }
    };

    window.addEventListener('offline', this.offlineHandler);
    window.addEventListener('online', this.onlineHandler);
  }

  private attachAuthListener(): void {
    if (this.config.onAuthReset === false) return;
    const auth = this.config.client?.auth;
    if (!auth?.onAuthStateChange) return;

    const { data } = auth.onAuthStateChange((event) => {
      if (this.disposed) return;
      if (event === 'SIGNED_IN' || event === 'SIGNED_OUT' || event === 'TOKEN_REFRESHED') {
        this.knownIds.clear();
        void this.fetchPage({ reason: 'initial' });
      }
    });

    this.authUnsubscribe = () => data.subscription.unsubscribe();
  }

  public dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.clearReconnectTimer();
    this.teardownChannel();

    if (this.authUnsubscribe) {
      try {
        this.authUnsubscribe();
      } catch {
        // ignore
      }
      this.authUnsubscribe = null;
    }

    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      if (this.offlineHandler) window.removeEventListener('offline', this.offlineHandler);
      if (this.onlineHandler) window.removeEventListener('online', this.onlineHandler);
    }

    this.listeners.clear();
  }
}
