import crypto from 'node:crypto';

export interface ParsedPcapEvent {
  id: string;
  timestamp: string;
  source_ip: string;
  source_port: number | null;
  destination_ip: string;
  destination_port: number | null;
  protocol: string;
  event_type: string;
  bytes_in: number;
  bytes_out: number;
  packets_in: number;
  packets_out: number;
  application: string;
  source: string;
  raw_event: Record<string, any>;
}

/**
 * Parses a standard libpcap (.pcap) binary buffer (Ethernet + IPv4 + TCP/UDP/ICMP)
 * into normalized network_event records.
 */
export function parsePcapBuffer(buffer: Buffer, filename = 'upload.pcap', maxEvents = 200): ParsedPcapEvent[] {
  if (buffer.length < 24) {
    throw new Error('File is too small to be a valid libpcap capture.');
  }

  const magicLE = buffer.readUInt32LE(0);
  const magicBE = buffer.readUInt32BE(0);

  let littleEndian = true;
  let nanoSec = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nanoSec = true;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    nanoSec = true;
  } else {
    throw new Error('Unsupported capture header. Please upload a standard libpcap (.pcap) file.');
  }

  const readU16 = (off: number) => (littleEndian ? buffer.readUInt16LE(off) : buffer.readUInt16BE(off));
  const readU32 = (off: number) => (littleEndian ? buffer.readUInt32LE(off) : buffer.readUInt32BE(off));

  const networkLinkType = readU32(20); // 1 = LINKTYPE_ETHERNET, 101 = RAW IP
  let offset = 24;
  const events: ParsedPcapEvent[] = [];
  let packetIndex = 0;

  while (offset + 16 <= buffer.length && events.length < maxEvents) {
    const tsSec = readU32(offset);
    const tsSub = readU32(offset + 4);
    const inclLen = readU32(offset + 8);
    offset += 16;

    if (inclLen === 0 || offset + inclLen > buffer.length) {
      break;
    }

    const pkt = buffer.subarray(offset, offset + inclLen);
    offset += inclLen;
    packetIndex += 1;

    let ipOffset = 0;
    if (networkLinkType === 1) {
      if (pkt.length < 14) continue;
      const etherType = pkt.readUInt16BE(12);
      if (etherType === 0x8100 && pkt.length >= 18) {
        if (pkt.readUInt16BE(16) !== 0x0800) continue;
        ipOffset = 18;
      } else if (etherType === 0x0800) {
        ipOffset = 14;
      } else {
        continue;
      }
    } else if (networkLinkType === 101) {
      ipOffset = 0;
    } else {
      continue;
    }

    if (ipOffset + 20 > pkt.length) continue;
    const versionIhl = pkt[ipOffset];
    const version = (versionIhl >> 4) & 0x0f;
    const ihl = (versionIhl & 0x0f) * 4;
    if (version !== 4 || ihl < 20 || ipOffset + ihl > pkt.length) continue;

    const totalLen = pkt.readUInt16BE(ipOffset + 2);
    const protoNum = pkt[ipOffset + 9];
    const srcIp = `${pkt[ipOffset + 12]}.${pkt[ipOffset + 13]}.${pkt[ipOffset + 14]}.${pkt[ipOffset + 15]}`;
    const dstIp = `${pkt[ipOffset + 16]}.${pkt[ipOffset + 17]}.${pkt[ipOffset + 18]}.${pkt[ipOffset + 19]}`;

    const l4Offset = ipOffset + ihl;
    let protocol = 'IP';
    let srcPort: number | null = null;
    let dstPort: number | null = null;
    let tcpFlagsStr = '';

    if (protoNum === 6 && l4Offset + 14 <= pkt.length) {
      protocol = 'TCP';
      srcPort = pkt.readUInt16BE(l4Offset);
      dstPort = pkt.readUInt16BE(l4Offset + 2);
      const flags = pkt[l4Offset + 13];
      const flagNames: string[] = [];
      if (flags & 0x02) flagNames.push('syn');
      if (flags & 0x10) flagNames.push('ack');
      if (flags & 0x01) flagNames.push('fin');
      if (flags & 0x04) flagNames.push('rst');
      if (flags & 0x08) flagNames.push('psh');
      tcpFlagsStr = flagNames.join(',');
    } else if (protoNum === 17 && l4Offset + 8 <= pkt.length) {
      protocol = 'UDP';
      srcPort = pkt.readUInt16BE(l4Offset);
      dstPort = pkt.readUInt16BE(l4Offset + 2);
    } else if (protoNum === 1) {
      protocol = 'ICMP';
    }

    const ms = tsSec * 1000 + (nanoSec ? Math.floor(tsSub / 1_000_000) : Math.floor(tsSub / 1000));
    const tsIso = new Date(ms > 0 ? ms : Date.now()).toISOString();
    const idSeed = `pcap:${filename}:${packetIndex}:${tsIso}:${srcIp}:${srcPort ?? ''}:${dstIp}:${dstPort ?? ''}`;
    const hash = crypto.createHash('sha256').update(idSeed).digest('hex');
    const uuid = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-8${hash.slice(17, 20)}-${hash.slice(20, 32)}`;

    events.push({
      id: uuid,
      timestamp: tsIso,
      source_ip: srcIp,
      source_port: srcPort,
      destination_ip: dstIp,
      destination_port: dstPort,
      protocol,
      event_type: protocol === 'TCP' || protocol === 'UDP' ? 'flow' : 'packet',
      bytes_in: totalLen || inclLen,
      bytes_out: 0,
      packets_in: 1,
      packets_out: 0,
      application: dstPort ? `${protocol}/${dstPort}` : protocol,
      source: 'pcap-upload',
      raw_event: {
        capture_file: filename,
        packet_index: packetIndex,
        length: inclLen,
        ...(protocol === 'TCP' ? { tcp: { tcp_flags: tcpFlagsStr, syn: tcpFlagsStr.includes('syn') ? 1 : 0 } } : {}),
      },
    });
  }

  return events;
}
