/* Qanas Offline QR Code Generator (ISO/IEC 18004 Model 2, ECC-L, Versions 1..10, Pure JS -> SVG) */
(function (root) {
  'use strict';

  // GF(256) exp/log tables using primitive polynomial 0x11D
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGenerator(eccCount) {
    let poly = [1];
    for (let i = 0; i < eccCount; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeEcc(data, eccCount) {
    const gen = rsGenerator(eccCount);
    const res = new Uint8Array(data.length + eccCount);
    res.set(data, 0);
    for (let i = 0; i < data.length; i++) {
      const coef = res[i];
      if (coef !== 0) {
        for (let j = 0; j < gen.length; j++) {
          res[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return res.slice(data.length);
  }

  // Version 1..10 ECC-L specs: [totalDataBytes, eccPerBlock, group1Blocks, group1Data, group2Blocks, group2Data, alignments]
  const VERSIONS = [
    null,
    [19, 7, 1, 19, 0, 0, []],
    [34, 10, 1, 34, 0, 0, [6, 18]],
    [55, 15, 1, 55, 0, 0, [6, 22]],
    [80, 20, 1, 80, 0, 0, [6, 26]],
    [108, 26, 1, 108, 0, 0, [6, 30]],
    [136, 18, 2, 68, 0, 0, [6, 34]],
    [156, 20, 2, 78, 0, 0, [6, 22, 38]],
    [194, 24, 2, 97, 0, 0, [6, 24, 42]],
    [232, 30, 2, 116, 0, 0, [6, 26, 46]],
    [274, 18, 2, 68, 2, 69, [6, 28, 50]],
  ];

  function encodeUtf8(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  }

  function pickVersion(byteLen) {
    for (let v = 1; v < VERSIONS.length; v++) {
      const cap = VERSIONS[v][0];
      const headerBits = v >= 10 ? 20 : 12; // 4-bit mode + 16/8-bit count
      const neededBytes = Math.ceil((headerBits + byteLen * 8) / 8);
      if (neededBytes <= cap) return v;
    }
    return 10;
  }

  function buildCodewords(bytes, version) {
    const [totalData, eccLen, g1b, g1d, g2b, g2d] = VERSIONS[version];
    const bits = [];
    const pushBits = (val, count) => {
      for (let i = count - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    };

    const countBits = version >= 10 ? 16 : 8;
    const maxInput = Math.floor((totalData * 8 - 4 - countBits) / 8);
    const payload = bytes.length > maxInput ? bytes.slice(0, maxInput) : bytes;

    pushBits(0b0100, 4); // Byte mode
    pushBits(payload.length, countBits);
    for (let i = 0; i < payload.length; i++) {
      pushBits(payload[i], 8);
    }

    const totalBits = totalData * 8;
    const term = Math.min(4, totalBits - bits.length);
    for (let i = 0; i < term; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const dataBytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      dataBytes.push(b);
    }

    const padPattern = [0xec, 0x11];
    let pi = 0;
    while (dataBytes.length < totalData) {
      dataBytes.push(padPattern[pi++ & 1]);
    }

    const blocks = [];
    const eccBlocks = [];
    let offset = 0;
    for (let i = 0; i < g1b; i++) {
      const blk = Uint8Array.from(dataBytes.slice(offset, offset + g1d));
      offset += g1d;
      blocks.push(blk);
      eccBlocks.push(rsComputeEcc(blk, eccLen));
    }
    for (let i = 0; i < g2b; i++) {
      const blk = Uint8Array.from(dataBytes.slice(offset, offset + g2d));
      offset += g2d;
      blocks.push(blk);
      eccBlocks.push(rsComputeEcc(blk, eccLen));
    }

    const interleaved = [];
    const maxDataLen = Math.max(g1d, g2d || 0);
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < blocks.length; b++) {
        if (i < blocks[b].length) interleaved.push(blocks[b][i]);
      }
    }
    for (let i = 0; i < eccLen; i++) {
      for (let b = 0; b < eccBlocks.length; b++) {
        interleaved.push(eccBlocks[b][i]);
      }
    }
    return interleaved;
  }

  function bchFormatInfo(mask) {
    // ECC Level L = 01
    const data = (0b01 << 3) | (mask & 7);
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
      if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function bchVersionInfo(version) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i--) {
      if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
    }
    return (version << 12) | rem;
  }

  function makeEmptyMatrix(size) {
    const mod = Array.from({ length: size }, () => new Uint8Array(size));
    const func = Array.from({ length: size }, () => new Uint8Array(size));
    return { size, mod, func };
  }

  function setFunctionModule(m, r, c, dark) {
    if (r < 0 || c < 0 || r >= m.size || c >= m.size) return;
    m.mod[r][c] = dark ? 1 : 0;
    m.func[r][c] = 1;
  }

  function drawFinder(m, row, col) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = row + dr;
        const c = col + dc;
        if (r < 0 || c < 0 || r >= m.size || c >= m.size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunctionModule(m, r, c, inOuter && (isBorder || isCenter));
      }
    }
  }

  function drawAlignment(m, row, col) {
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const dist = Math.max(Math.abs(dr), Math.abs(dc));
        setFunctionModule(m, row + dr, col + dc, dist !== 1);
      }
    }
  }

  function drawPatterns(m, version) {
    const n = m.size;
    drawFinder(m, 0, 0);
    drawFinder(m, 0, n - 7);
    drawFinder(m, n - 7, 0);

    for (let i = 8; i < n - 8; i++) {
      const dark = i % 2 === 0;
      setFunctionModule(m, 6, i, dark);
      setFunctionModule(m, i, 6, dark);
    }

    const aligns = VERSIONS[version][6];
    for (let i = 0; i < aligns.length; i++) {
      for (let j = 0; j < aligns.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === aligns.length - 1) || (i === aligns.length - 1 && j === 0)) {
          continue;
        }
        drawAlignment(m, aligns[i], aligns[j]);
      }
    }

    // Reserve format info + dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        setFunctionModule(m, 8, i, false);
        setFunctionModule(m, i, 8, false);
      }
    }
    for (let i = 0; i < 8; i++) {
      setFunctionModule(m, 8, n - 1 - i, false);
      setFunctionModule(m, n - 1 - i, 8, false);
    }
    setFunctionModule(m, n - 8, 8, true);

    if (version >= 7) {
      const vbits = bchVersionInfo(version);
      for (let i = 0; i < 18; i++) {
        const bit = ((vbits >>> i) & 1) === 1;
        const r = Math.floor(i / 3);
        const c = n - 11 + (i % 3);
        setFunctionModule(m, r, c, bit);
        setFunctionModule(m, c, r, bit);
      }
    }
  }

  function applyFormatInfo(m, mask) {
    const fmt = bchFormatInfo(mask);
    const n = m.size;
    for (let i = 0; i < 15; i++) {
      const bit = ((fmt >>> i) & 1) === 1;
      // Vertical strip top-left / bottom-left
      if (i < 6) m.mod[i][8] = bit ? 1 : 0;
      else if (i < 8) m.mod[i + 1][8] = bit ? 1 : 0;
      else m.mod[n - 15 + i][8] = bit ? 1 : 0;

      // Horizontal strip top-right / top-left
      if (i < 8) m.mod[8][n - 1 - i] = bit ? 1 : 0;
      else if (i < 9) m.mod[8][15 - i] = bit ? 1 : 0;
      else m.mod[8][14 - i] = bit ? 1 : 0;
    }
    m.mod[n - 8][8] = 1;
  }

  function placeData(m, codewords) {
    const n = m.size;
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let up = true;
    for (let right = n - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let v = 0; v < n; v++) {
        const r = up ? n - 1 - v : v;
        for (let lr = 0; lr < 2; lr++) {
          const c = right - lr;
          if (!m.func[r][c]) {
            let bit = 0;
            if (bitIdx < totalBits) {
              bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            m.mod[r][c] = bit;
          }
        }
      }
      up = !up;
    }
  }

  function maskFn(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
      case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
      case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
      default: return false;
    }
  }

  function penaltyScore(m) {
    const n = m.size;
    let score = 0;
    for (let r = 0; r < n; r++) {
      let runColor = m.mod[r][0], runLen = 1;
      for (let c = 1; c < n; c++) {
        if (m.mod[r][c] === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score += 1;
        } else {
          runColor = m.mod[r][c];
          runLen = 1;
        }
      }
    }
    for (let c = 0; c < n; c++) {
      let runColor = m.mod[0][c], runLen = 1;
      for (let r = 1; r < n; r++) {
        if (m.mod[r][c] === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score += 1;
        } else {
          runColor = m.mod[r][c];
          runLen = 1;
        }
      }
    }
    for (let r = 0; r < n - 1; r++) {
      for (let c = 0; c < n - 1; c++) {
        const v = m.mod[r][c];
        if (v === m.mod[r][c + 1] && v === m.mod[r + 1][c] && v === m.mod[r + 1][c + 1]) {
          score += 3;
        }
      }
    }
    return score;
  }

  function generateMatrix(text) {
    const bytes = encodeUtf8(String(text || ''));
    const version = pickVersion(bytes.length);
    const codewords = buildCodewords(bytes, version);
    const size = 17 + version * 4;

    const base = makeEmptyMatrix(size);
    drawPatterns(base, version);
    placeData(base, codewords);

    let bestMask = 0;
    let bestScore = Infinity;
    let bestMat = null;

    for (let mask = 0; mask < 8; mask++) {
      const m = makeEmptyMatrix(size);
      for (let r = 0; r < size; r++) {
        m.func[r].set(base.func[r]);
        for (let c = 0; c < size; c++) {
          const val = base.mod[r][c];
          m.mod[r][c] = !m.func[r][c] && maskFn(mask, r, c) ? val ^ 1 : val;
        }
      }
      applyFormatInfo(m, mask);
      const sc = penaltyScore(m);
      if (sc < bestScore) {
        bestScore = sc;
        bestMask = mask;
        bestMat = m;
      }
    }
    return bestMat;
  }

  function toSvg(text, sizePx) {
    const m = generateMatrix(text);
    const q = 2; // quiet zone modules
    const dim = m.size + q * 2;
    const px = sizePx || 72;
    let d = '';
    for (let r = 0; r < m.size; r++) {
      for (let c = 0; c < m.size; c++) {
        if (m.mod[r][c]) {
          d += `M${c + q},${r + q}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${d}" fill="#000000"/></svg>`;
  }

  root.QanasQR = { generateMatrix, toSvg, svg: toSvg };
})(window);
