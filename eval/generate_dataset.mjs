// Generates a 210-sample labeled evaluation dataset locally (git-ignored):
// - 100 positive samples (category A: illegal wagering + obfuscation)
// - 40 positive samples (phishing / illegal_lending / illegal_investment)
// - 70 benign hard negatives (news, commercial catalog, schedule, puzzle, etc.)
// Split 50/50 deterministically into calibration (105) and test (105).

import fs from "node:fs";
import path from "node:path";

const outPath = path.resolve("eval/dataset.jsonl");
const records = [];

const decodeTemplate = (b64, vars = {}) => {
  let text = Buffer.from(b64, "base64").toString("utf8");
  for (const [k, v] of Object.entries(vars)) {
    text = text.replaceAll(k, String(v));
  }
  return text;
};

const POS_A_TEMPLATES = [
  {
    host: (i) => `sample-wagering-a-${i}.example.test`,
    age: (i) => 5 + (i % 20),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPkRhZnRhciBTbG90IEdhY29yIE1heHdpbiBSVFAgTGl2ZSAjX19JX188L3RpdGxlPjwvaGVhZD48Ym9keT48Zm9ybT48aW5wdXQgbmFtZT0ndScvPjxpbnB1dCB0eXBlPSdwYXNzd29yZCcvPjwvZm9ybT48cD5NYWluIE1haGpvbmcgV2F5cyAyIGRhbiBHYXRlcyBvZiBPbHltcHVzIGRhcmkgUHJhZ21hdGljIFBsYXkgZGFuIFBHIFNvZnQuIERlcG9zaXQgcHVsc2EgdGFucGEgcG90b25nYW4gYXRhdSBCQ0EgX19CQ0FfXy4gV2l0aGRyYXcga2lsYXQuPC9wPjwvYm9keT48L2h0bWw+",
    vars: (i) => ({ __I__: i, __BCA__: 1000000000 + i * 7 }),
  },
  {
    host: (i) => `sample-wagering-b-${i}.example.test`,
    age: (i) => 10 + (i % 15),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPvCdl6bwnZef8J2XovCdl6cgRzRjb3IgQW50aSBSdW5na2FkICZhbXA7IFNjYXR0ZXIgSGl0YW08L3RpdGxlPjwvaGVhZD48Ym9keT48Zm9ybT48aW5wdXQgbmFtZT0naWQnLz48aW5wdXQgdHlwZT0ncGFzc3dvcmQnLz48L2Zvcm0+PHA+UG9sYSBnYWNvciBNYWhqb25nIFdpbnMgZGFuIFN0YXJsaWdodCBQcmluY2VzcyAoUEcgU29mdCwgSGFiYW5lcm8pLiBEZXBvIDUwMDAgdmlhIERBTkEgMDgxMl9fREFOQV9fIGF0YXUgUVJJUy4gTGluayBhbHRlcm5hdGlmIGxvZ2luIG1lbWJlci48L3A+PC9ib2R5PjwvaHRtbD4=",
    vars: (i) => ({ __DANA__: String(10000000 + i).slice(0, 8) }),
  },
  {
    host: (i) => `sample-wagering-c-${i}.example.test`,
    age: (i) => 7 + (i % 25),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPkJhbmRhciBUb2dlbCBIb25na29uZyBTeWRuZXkgU2luZ2Fwb3JlIFRvdG8gTWFjYXU8L3RpdGxlPjwvaGVhZD48Ym9keT48Zm9ybT48aW5wdXQgbmFtZT0ndXNlcicvPjxpbnB1dCB0eXBlPSdwYXNzd29yZCcvPjwvZm9ybT48cD5QYXNhcmFuIHRvZ2VsIG9ubGluZSByZXNtaSA0ZCAzZCAyZC4gRGVwb3NpdCBCUkkgMDM0MTAxMDBfX0JSSV9fIGRhbiBXRCBjZXBhdCB0YW5wYSBwb3Rvbmdhbi48L3A+PC9ib2R5PjwvaHRtbD4=",
    vars: (i) => ({ __BRI__: String(1000000 + i).slice(0, 7) }),
  },
  {
    host: (i) => `sample-wagering-d-${i}.example.test`,
    age: (i) => 12 + (i % 18),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPkFnZW4gQm9sYSBNaXggUGFybGF5IFNCT0JFVCAmYW1wOyBMaXZlIENhc2lubzwvdGl0bGU+PC9oZWFkPjxib2R5Pjxmb3JtPjxpbnB1dCBuYW1lPSd1Jy8+PGlucHV0IHR5cGU9J3Bhc3N3b3JkJy8+PC9mb3JtPjxwPkp1ZGkgYm9sYSBzcG9ydHNib29rIG1peCBwYXJsYXksIGJhY2NhcmF0LCByb3VsZXR0ZSwgZGFuIHNhYnVuZyBheWFtIFNWMzg4LiBEZXBvc2l0IHZpYSBPVk8gMDg1N19fT1ZPX18gZGFuIHdpdGhkcmF3IDI0IGphbS48L3A+PC9ib2R5PjwvaHRtbD4=",
    vars: (i) => ({ __OVO__: String(20000000 + i).slice(0, 8) }),
  },
  {
    host: (i) => `sample-wagering-e-${i}.example.test`,
    age: (i) => 4 + (i % 20),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPkJvY29yYW4gU3BhY2VtYW4gJmFtcDsgQXZpYXRvciBDcmFzaCBHYW1lIEpQIFBhdXM8L3RpdGxlPjwvaGVhZD48Ym9keT48Zm9ybT48aW5wdXQgbmFtZT0ndScvPjxpbnB1dCB0eXBlPSdwYXNzd29yZCcvPjwvZm9ybT48cD5NYWluIGNyYXNoIGdhbWUgU3BhY2VtYW4gZGFuIEF2aWF0b3IgKFByYWdtYXRpYyBQbGF5LCBTcHJpYmUpLiBCb251cyBuZXcgbWVtYmVyIGRhbiBha3VuIHBybyBzbG90IHJlY2VoLiBUcmFuc2ZlciByZWtlbmluZyBNYW5kaXJpIDEzMjAwX19NRFJfXy48L3A+PC9ib2R5PjwvaHRtbD4=",
    vars: (i) => ({ __MDR__: String(10000000 + i).slice(0, 8) }),
  },
];

for (let i = 0; i < 100; i++) {
  const t = POS_A_TEMPLATES[i % POS_A_TEMPLATES.length];
  const site_key = t.host(i);
  records.push({
    id: `gamble-${i + 1}`,
    site_key,
    url: `https://${site_key}/`,
    label: "online_gambling",
    split: i % 2 === 0 ? "calibration" : "test",
    domain_age_days: t.age(i),
    html: decodeTemplate(t.b64, t.vars(i)),
  });
}

const POS_B_TEMPLATES = [
  {
    label: "phishing",
    host: (i) => `sample-phish-a-${i}.example.test`,
    age: (i) => 3 + (i % 10),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPlZlcmlmaWthc2kgQWt1biBLbGlrQkNBIEJhbmsgQ2VudHJhbCBBc2lhPC90aXRsZT48L2hlYWQ+PGJvZHk+PGgxPkFrdW4gQW5kYSBEaWJsb2tpcjwvaDE+PHA+S29uZmlybWFzaSBzZWdlcmEgYWt1biBCQ0EgTW9iaWxlIEFuZGEgYWdhciB0aWRhayB0ZXJibG9raXIuPC9wPjxmb3JtIGFjdGlvbj0naHR0cHM6Ly9zaW5rLWEtX19JX18uZXhhbXBsZS50ZXN0L3N0ZWFsJz48aW5wdXQgbmFtZT0ndXNlcicvPjxpbnB1dCB0eXBlPSdwYXNzd29yZCcvPjwvZm9ybT48L2JvZHk+PC9odG1sPg==",
    vars: (i) => ({ __I__: i }),
  },
  {
    label: "phishing",
    host: (i) => `sample-phish-b-${i}.example.test`,
    age: (i) => 2 + (i % 9),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPlNlbGFtYXQgQW5kYSBNZW5hbmcgVW5kaWFuIEJSSW1vIEJSSTwvdGl0bGU+PC9oZWFkPjxib2R5PjxoMT5LbGFpbSBIYWRpYWggQmFuayBSYWt5YXQgSW5kb25lc2lhPC9oMT48cD5Lb25maXJtYXNpIHNlZ2VyYSBsb2dpbiBCUkltbyB1bnR1ayBrbGFpbSBoYWRpYWguPC9wPjxmb3JtIGFjdGlvbj0naHR0cHM6Ly9zaW5rLWItX19JX18uZXhhbXBsZS50ZXN0L3Bvc3QnPjxpbnB1dCBuYW1lPSd1Jy8+PGlucHV0IHR5cGU9J3Bhc3N3b3JkJy8+PC9mb3JtPjwvYm9keT48L2h0bWw+",
    vars: (i) => ({ __I__: i }),
  },
  {
    label: "illegal_lending",
    host: (i) => `sample-lending-${i}.example.test`,
    age: (i) => 6 + (i % 12),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPlBpbmphbWFuIENlcGF0IFRhbnBhIEJJIENoZWNraW5nIENhaXIgNSBNZW5pdDwvdGl0bGU+PC9oZWFkPjxib2R5PjxwPlBpbmphbWFuIGNlcGF0IHRhbnBhIGJpIGNoZWNraW5nIGxhbmdzdW5nIGNhaXIsIGh1YnVuZ2kgV2hhdHNBcHAgZGFuIHRyYW5zZmVyIGJpYXlhIGFkbWluIEJDQSBfX0JDQTJfXy48L3A+PGEgaHJlZj0naHR0cHM6Ly9zYW1wbGUtbGVuZGluZy1fX0lfXy5leGFtcGxlLnRlc3QvYXBwLmFwayc+VW5kdWggQVBLPC9hPjxhIGhyZWY9J2h0dHBzOi8vd2EubWUvNjI4MTNfX1dBMV9fJz5XQTwvYT48L2JvZHk+PC9odG1sPg==",
    vars: (i) => ({ __I__: i, __BCA2__: 2000000000 + i, __WA1__: String(10000000 + i).slice(0, 8) }),
  },
  {
    label: "illegal_investment",
    host: (i) => `sample-invest-${i}.example.test`,
    age: (i) => 8 + (i % 14),
    b64: "PGh0bWw+PGhlYWQ+PHRpdGxlPkludmVzdGFzaSBQcm9maXQgSGFyaWFuIFJvYm90IFRyYWRpbmcgUmVzbWk8L3RpdGxlPjwvaGVhZD48Ym9keT48cD5JbnZlc3Rhc2kgcHJvZml0IGhhcmlhbiA1JSBkZW5nYW4gcm9ib3QgdHJhZGluZyBvdG9tYXRpcy4gVHJhbnNmZXIgbW9kYWwga2UgcmVrZW5pbmcgTWFuZGlyaSAxMzcwMF9fTURSMl9fIGxhbHUga29uZmlybWFzaSB2aWEgV2hhdHNBcHAuPC9wPjxhIGhyZWY9J2h0dHBzOi8vd2EubWUvNjI4MTVfX1dBMl9fJz5XQSBBZG1pbjwvYT48L2JvZHk+PC9odG1sPg==",
    vars: (i) => ({ __MDR2__: String(10000000 + i).slice(0, 8), __WA2__: String(10000000 + i).slice(0, 8) }),
  },
];

for (let i = 0; i < 40; i++) {
  const t = POS_B_TEMPLATES[i % POS_B_TEMPLATES.length];
  const site_key = t.host(i);
  records.push({
    id: `threat-${i + 1}`,
    site_key,
    url: `https://${site_key}/`,
    label: t.label,
    split: i % 2 === 0 ? "calibration" : "test",
    domain_age_days: t.age(i),
    html: decodeTemplate(t.b64, t.vars(i)),
  });
}

const BENIGN_TEMPLATES = [
  (i) => ({
    site_key: `sample-news-${i}.example.test`,
    age: 1400 + i * 5,
    html: `<html><head><title>Berita Terkini: Komdigi Blokir Situs dan Edukasi Keamanan Siber</title></head><body><article><p>Berita terkini tentang literasi digital serta laporan masyarakat. Komdigi mengajak warga melapor konten berbahaya lewat aduankonten.id.</p></article></body></html>`,
  }),
  (i) => ({
    site_key: `sample-sanitair-${i}.example.test`,
    age: 1800 + i * 3,
    html: `<html><head><title>Katalog Produk Sanitair TOTO &amp; Perlengkapan Kamar Mandi</title></head><body><p>Distributor keran air, wastafel, dan kloset TOTO bergaransi resmi. Pengiriman ke Jakarta, Bandung, dan Bandar Lampung.</p></body></html>`,
  }),
  (i) => ({
    site_key: `sample-airport-${i}.example.test`,
    age: 1500 + i * 4,
    html: `<html><head><title>Jadwal Bandar Udara &amp; Time Slot Parkir Terminal</title></head><body><p>Informasi jadwal penerbangan bandar udara dan pemesanan time slot parkir kendaraan di area terminal penumpang.</p></body></html>`,
  }),
  (i) => ({
    site_key: `sample-puzzle-${i}.example.test`,
    age: 1300 + i * 2,
    html: `<html><head><title>Permainan Papan Mahjong Solitaire Klasik Gratis</title></head><body><p>Mainkan teka-teki mahjong klasik offline untuk melatih memori. Tidak memakai uang asli dan tidak memerlukan registrasi.</p></body></html>`,
  }),
  (i) => ({
    site_key: `sample-optics-${i}.example.test`,
    age: 1600 + i * 6,
    html: `<html><head><title>Kacamata Aviator &amp; Artikel Scatter Plot Sains Data</title></head><body><p>Toko optik kacamata aviator klasik serta catatan belajar membuat grafik scatter plot untuk mahasiswa teknik dan penggemar pizza Domino's.</p></body></html>`,
  }),
  (i) => ({
    site_key: `sample-sports-${i}.example.test`,
    age: 2000 + i * 2,
    html: `<html><head><title>Berita Olahraga Bola Liga Indonesia &amp; Review Film Casino Royale</title></head><body><p>Hasil pertandingan sepak bola pekan ini dan ulasan sinema klasik Casino Royale serta teknik ekspresi poker face dalam teater.</p></body></html>`,
  }),
  (i) => ({
    site_key: `sample-umkm-${i}.example.test`,
    age: 1200 + i * 3,
    html: `<html><head><title>Direktori UMKM Kuliner &amp; Kerajinan Nusantara</title></head><body><p>Komunitas pelaku usaha mikro dan kecil berbagi tips pemasaran produk kopi, batik, dan makanan ringan lokal.</p></body></html>`,
  }),
];

for (let i = 0; i < 70; i++) {
  const sample = BENIGN_TEMPLATES[i % BENIGN_TEMPLATES.length](i);
  records.push({
    id: `benign-${i + 1}`,
    site_key: sample.site_key,
    url: `https://${sample.site_key}/`,
    label: "benign",
    split: i % 2 === 0 ? "calibration" : "test",
    domain_age_days: sample.age,
    html: sample.html,
  });
}

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
console.log(`Wrote ${records.length} labeled evaluation samples to ${outPath}`);
