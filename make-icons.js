const fs = require("fs");
const path = require("path");
const zlib = require("zlib");

// ይህ ስክሪፕት የ C+ እና የቀስት/ሮኬት ዲዛይኑን ወደ እውነተኛ 192x192 እና 512x512 PNG ይቀይራል
function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(px - x1, py - y1);
  let t = ((px - x1) * dx + (py - y1) * dy) / lenSq;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function buildPng(size) {
  const bgTop = [0x0b, 0x15, 0x30];
  const bgBot = [0x05, 0x09, 0x14];
  const gold = [0xfa, 0xcc, 0x15];
  const cyan = [0x38, 0xbd, 0xf8];

  const rowBytes = 1 + size * 3;
  const raw = Buffer.alloc(rowBytes * size);

  const borderPad = Math.round(size * 0.04);
  const borderThick = Math.max(3, Math.round(size * 0.018));

  // የቀስቱ መስመር ነጥቦች (ከታች ግራ ወደ ላይ ቀኝ)
  const ax1 = size * 0.18, ay1 = size * 0.76;
  const ax2 = size * 0.74, ay2 = size * 0.26;
  const shaftThick = Math.max(4, Math.round(size * 0.025));

  // የቀስቱ ራስ (ትሪያንግል / ሮኬት)
  const tipX = size * 0.78, tipY = size * 0.22;
  const wing1X = size * 0.62, wing1Y = size * 0.24;
  const wing2X = size * 0.75, wing2Y = size * 0.39;

  // የ C ቅርጽ ማዕከል እና ራዲየስ
  const cCenterX = size * 0.42;
  const cCenterY = size * 0.54;
  const cRadius = size * 0.21;
  const cThick = Math.max(5, Math.round(size * 0.048));

  // የ + ምልክት ማዕከል
  const plusX = size * 0.67;
  const plusY = size * 0.56;
  const plusHalf = size * 0.075;
  const plusThick = Math.max(4, Math.round(size * 0.036));

  for (let y = 0; y < size; y++) {
    const rowStart = y * rowBytes;
    raw[rowStart] = 0;

    for (let x = 0; x < size; x++) {
      // ዳራ (gradient)
      const tGrad = (x + y) / (2 * size);
      let rgb = [
        Math.round(bgTop[0] + (bgBot[0] - bgTop[0]) * tGrad),
        Math.round(bgTop[1] + (bgBot[1] - bgTop[1]) * tGrad),
        Math.round(bgTop[2] + (bgBot[2] - bgTop[2]) * tGrad)
      ];

      // ወርቃማ ፍሬም
      const onGoldBorder =
        x >= borderPad &&
        x < size - borderPad &&
        y >= borderPad &&
        y < size - borderPad &&
        (x < borderPad + borderThick ||
          x >= size - borderPad - borderThick ||
          y < borderPad + borderThick ||
          y >= size - borderPad - borderThick);

      // ሰማያዊ የቀስት መስመር
      const onShaft = distToSegment(x, y, ax1, ay1, ax2, ay2) <= shaftThick;

      // ወርቃማ የቀስት ራስ (barycentric triangle check)
      const denom = (wing1Y - wing2Y) * (tipX - wing2X) + (wing2X - wing1X) * (tipY - wing2Y);
      const a = denom !== 0 ? ((wing1Y - wing2Y) * (x - wing2X) + (wing2X - wing1X) * (y - wing2Y)) / denom : -1;
      const b = denom !== 0 ? ((wing2Y - tipY) * (x - wing2X) + (tipX - wing2X) * (y - wing2Y)) / denom : -1;
      const c = 1 - a - b;
      const inArrowHead = a >= 0 && b >= 0 && c >= 0;

      // የ C ፊደል (ክብ ከቀኝ በኩል ክፍት)
      const dxC = x - cCenterX;
      const dyC = y - cCenterY;
      const rC = Math.hypot(dxC, dyC);
      const angC = Math.atan2(dyC, dxC);
      const onC =
        Math.abs(rC - cRadius) <= cThick / 2 &&
        !(angC > -0.62 && angC < 0.62);

      // የ + ምልክት
      const onPlus =
        (Math.abs(y - plusY) <= plusThick / 2 && Math.abs(x - plusX) <= plusHalf) ||
        (Math.abs(x - plusX) <= plusThick / 2 && Math.abs(y - plusY) <= plusHalf);

      if (onGoldBorder || inArrowHead || onC) {
        rgb = gold;
      } else if (onShaft || onPlus) {
        rgb = cyan;
      }

      const px = rowStart + 1 + x * 3;
      raw[px] = rgb[0];
      raw[px + 1] = rgb[1];
      raw[px + 2] = rgb[2];
    }
  }

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;

  const idat = zlib.deflateSync(raw, { level: 9 });
  const iend = Buffer.alloc(0);

  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", iend)
  ]);
}

for (const size of [192, 512]) {
  fs.writeFileSync(path.join(__dirname, `icon-${size}.png`), buildPng(size));
}

console.log("Updated icon-192.png and icon-512.png successfully.");