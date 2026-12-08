// Graphiques (Chart.js, MIT ; G-294) : chargés à la demande, seulement sur les pages qui ont un
// élément [data-chart]. Données passées par attributs (filtre json_attr) :
//   data-series      [{name, data, color?, dashed?}] ; dashed : ligne de référence en pointillés,
//                    sans aire (limite allouée, G-298)
//   data-categories  libellés de l'axe X
//   data-max         maximum de l'axe Y (facultatif)
//   data-unit        suffixe des valeurs (« % »)
// CSP : Chart.js dessine dans un <canvas>, n'injecte aucune feuille de style et ne règle les
// styles que par le CSSOM (élément.style), que style-src 'self' autorise.

import { CategoryScale, Chart, Filler, Legend, LinearScale, LineController, LineElement, PointElement, Tooltip } from 'chart.js';

Chart.register(LineController, LineElement, PointElement, LinearScale, CategoryScale, Filler, Tooltip, Legend);

// Thème « Nordique » (G-051, rouge W3Panel depuis G-389) : rouge, noir (gris clair en mode sombre), puis les couleurs
// d'état du thème.
export const PALETTE = { light: ['#ff0900', '#171717', '#16a34a', '#0284c7', '#d97706'], dark: ['#ff0900', '#e5e5e5', '#22c55e', '#38bdf8', '#f59e0b'] };

// Écran étroit (sous sm, 640 px) : moins de libellés sur l'axe X, qui se chevauchaient.
export const NARROW = 640;

export function tickLimit(viewportWidth) {
  return viewportWidth < NARROW ? 3 : 6;
}

// Couleur #rrggbb avec une opacité (remplissage de l'aire).
export function withAlpha(hex, alpha) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

// Lit les attributs data-* d'un élément [data-chart].
export function chartData(dataset) {
  return {
    series: JSON.parse(dataset.series || '[]'),
    categories: JSON.parse(dataset.categories || '[]'),
    max: dataset.max !== undefined && dataset.max !== '' ? Number(dataset.max) : undefined,
    unit: dataset.unit || '',
  };
}

export function formatValue(v, unit) {
  return `${Math.round(v * 100) / 100}${unit}`;
}

// Configuration Chart.js d'un graphique : aire légère, trait droit, sans animation, axe Y depuis 0.
export function chartConfig({ series, categories, max, unit }, dark, viewportWidth) {
  const palette = PALETTE[dark ? 'dark' : 'light'];
  const text = dark ? '#94a3b8' : '#64748b';
  const grid = dark ? '#262626' : '#e2e8f0';
  return {
    type: 'line',
    data: {
      labels: categories,
      datasets: series.map((s, i) => {
        if (s.dashed) {
          const ref = s.color || text;
          return {
            label: s.name,
            data: s.data,
            borderColor: ref,
            backgroundColor: ref,
            borderWidth: 1.5,
            borderDash: [6, 4],
            tension: 0,
            fill: false,
            pointRadius: 0,
            pointHoverRadius: 0,
          };
        }
        const color = s.color || palette[i % palette.length];
        return {
          label: s.name,
          data: s.data,
          borderColor: color,
          backgroundColor: withAlpha(color, 0.08),
          borderWidth: 2,
          tension: 0,
          fill: 'origin',
          pointRadius: 0,
          pointHoverRadius: 4,
          pointBackgroundColor: color,
        };
      }),
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          grid: { display: false },
          border: { display: false },
          ticks: { color: text, maxRotation: 0, autoSkip: true, maxTicksLimit: tickLimit(viewportWidth) },
        },
        y: {
          min: 0,
          max,
          grid: { color: grid, drawTicks: false },
          border: { display: false, dash: [4, 4] },
          ticks: { color: text, padding: 8, maxTicksLimit: 6, callback: (v) => formatValue(v, unit) },
        },
      },
      plugins: {
        legend: {
          display: series.length > 1,
          position: 'bottom',
          labels: { color: text, usePointStyle: true, pointStyle: 'circle', boxWidth: 8, boxHeight: 8 },
        },
        tooltip: {
          backgroundColor: dark ? '#171717' : '#ffffff',
          titleColor: dark ? '#e5e5e5' : '#171717',
          bodyColor: dark ? '#d4d4d4' : '#404040',
          borderColor: grid,
          borderWidth: 1,
          usePointStyle: true,
          callbacks: { label: (ctx) => `${ctx.dataset.label}: ${ctx.parsed.y}${unit}` },
        },
      },
      // Le nombre de libellés de l'axe X suit la largeur de la fenêtre (comme avant G-294).
      onResize: (chart) => {
        chart.options.scales.x.ticks.maxTicksLimit = tickLimit(window.innerWidth);
      },
    },
  };
}

export function renderCharts(doc) {
  const dark = doc.documentElement.classList.contains('dark');
  Chart.defaults.font.family = getComputedStyle(doc.body).fontFamily;
  for (const el of doc.querySelectorAll('[data-chart]')) {
    // Conteneur positionné : Chart.js mesure le parent du canvas (hauteur fixée par h-60).
    el.style.position = 'relative';
    const canvas = doc.createElement('canvas');
    el.replaceChildren(canvas);
    new Chart(canvas, chartConfig(chartData(el.dataset), dark, window.innerWidth));
  }
}
