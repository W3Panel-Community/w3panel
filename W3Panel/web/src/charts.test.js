// Tests des graphiques (npm test ; G-294).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chartConfig, chartData, formatValue, PALETTE, tickLimit, withAlpha } from './charts.js';

const twoSeries = {
  series: [{ name: 'Charge', data: [1, 2.5, null] }, { name: 'Pointe', data: [3, 4, 5], color: '#0284c7' }],
  categories: ['10:00', '10:05', '10:10'],
  max: 100,
  unit: '%',
};

test('attributs data-* : séries, libellés, maximum, unité', () => {
  const d = chartData({ series: '[{"name":"CPU","data":[1,2]}]', categories: '["a","b"]', max: '100', unit: '%' });
  assert.deepEqual(d, { series: [{ name: 'CPU', data: [1, 2] }], categories: ['a', 'b'], max: 100, unit: '%' });
  // Maximum absent ou vide : axe Y libre ; attributs manquants : graphique vide.
  assert.equal(chartData({ max: '' }).max, undefined);
  assert.deepEqual(chartData({}), { series: [], categories: [], max: undefined, unit: '' });
  assert.equal(chartData({ max: '0' }).max, 0);
});

test('séries : nom, données, couleur de la palette ou imposée, aire à 8 %', () => {
  const ds = chartConfig(twoSeries, false, 1280).data.datasets;
  assert.equal(ds.length, 2);
  assert.equal(ds[0].label, 'Charge');
  assert.deepEqual(ds[0].data, [1, 2.5, null]);
  assert.equal(ds[0].borderColor, PALETTE.light[0]);
  assert.equal(ds[1].borderColor, '#0284c7');
  assert.equal(ds[0].backgroundColor, 'rgba(255, 9, 0, 0.08)');
  assert.equal(ds[0].fill, 'origin');
  assert.equal(ds[0].tension, 0);
  assert.equal(ds[0].pointRadius, 0);
  assert.deepEqual(chartConfig(twoSeries, false, 1280).data.labels, twoSeries.categories);
});

test('mode sombre : palette sombre, couleurs de texte et de grille', () => {
  const cfg = chartConfig(twoSeries, true, 1280);
  assert.equal(cfg.data.datasets[0].borderColor, PALETTE.dark[0]);
  assert.equal(cfg.options.scales.x.ticks.color, '#94a3b8');
  assert.equal(cfg.options.scales.y.grid.color, '#262626');
  assert.equal(chartConfig(twoSeries, false, 1280).options.scales.y.grid.color, '#e2e8f0');
});

test('palette : couleurs reprises au-delà de cinq séries', () => {
  const series = Array.from({ length: 7 }, (_, i) => ({ name: `s${i}`, data: [] }));
  const ds = chartConfig({ series, categories: [], unit: '' }, false, 1280).data.datasets;
  assert.equal(ds[5].borderColor, PALETTE.light[0]);
  assert.equal(ds[6].borderColor, PALETTE.light[1]);
});

test('axe Y : depuis 0, maximum facultatif, unité arrondie au centième', () => {
  const y = chartConfig(twoSeries, false, 1280).options.scales.y;
  assert.equal(y.min, 0);
  assert.equal(y.max, 100);
  assert.equal(y.ticks.maxTicksLimit, 6);
  assert.equal(y.ticks.callback(12.3456), '12.35%');
  assert.equal(chartConfig({ ...twoSeries, max: undefined }, false, 1280).options.scales.y.max, undefined);
  assert.equal(formatValue(2, ' Mo'), '2 Mo');
});

test('info-bulle : nom de la série, valeur et unité', () => {
  const label = chartConfig(twoSeries, false, 1280).options.plugins.tooltip.callbacks.label;
  assert.equal(label({ dataset: { label: 'Charge' }, parsed: { y: 2.5 } }), 'Charge: 2.5%');
});

test('légende seulement à partir de deux séries', () => {
  assert.equal(chartConfig(twoSeries, false, 1280).options.plugins.legend.display, true);
  const one = { ...twoSeries, series: [twoSeries.series[0]] };
  assert.equal(chartConfig(one, false, 1280).options.plugins.legend.display, false);
});

test('axe X : six libellés, trois sous 640 px', () => {
  assert.equal(tickLimit(1280), 6);
  assert.equal(tickLimit(640), 6);
  assert.equal(tickLimit(639), 3);
  assert.equal(chartConfig(twoSeries, false, 400).options.scales.x.ticks.maxTicksLimit, 3);
  assert.equal(chartConfig(twoSeries, false, 1280).options.scales.x.ticks.maxTicksLimit, 6);
});

test('sans animation, hauteur imposée par le conteneur', () => {
  const o = chartConfig(twoSeries, false, 1280).options;
  assert.equal(o.animation, false);
  assert.equal(o.maintainAspectRatio, false);
  assert.deepEqual(o.interaction, { mode: 'index', intersect: false });
});

test('couleur avec opacité', () => {
  assert.equal(withAlpha('#171717', 0.5), 'rgba(23, 23, 23, 0.5)');
  assert.equal(withAlpha('#ffffff', 1), 'rgba(255, 255, 255, 1)');
});

test('ligne de référence en pointillés : sans aire, couleur du texte (G-298)', () => {
  const cfg = chartConfig({ series: [{ name: 'Mémoire', data: [1, 2] }, { name: 'Allouée', data: [5, 5], dashed: true }], categories: ['a', 'b'], unit: ' MB' }, false, 1280);
  const [used, ref] = cfg.data.datasets;
  assert.equal(used.fill, 'origin');
  assert.deepEqual(ref.borderDash, [6, 4]);
  assert.equal(ref.fill, false);
  assert.equal(ref.borderColor, '#64748b');
  assert.equal(chartConfig({ series: [{ name: 'L', data: [1], dashed: true }], categories: ['a'], unit: '' }, true, 1280).data.datasets[0].borderColor, '#94a3b8');
  // La palette des séries normales ne saute pas la position de la ligne de référence.
  assert.equal(used.borderColor, PALETTE.light[0]);
});
