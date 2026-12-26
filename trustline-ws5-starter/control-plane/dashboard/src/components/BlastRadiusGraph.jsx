import React from 'react';

const MAX_GRAPH_NODES = 4;
const COLUMN_X = { package: 110, builds: 420, images: 750, workloads: 1070 };
const NODE_WIDTH = 250;
const NODE_HEIGHT = 76;

function truncate(value, length = 29) {
  const text = String(value || 'Not reported');
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

function stackY(index, count) {
  if (count <= 1) return 242;
  const usable = 430;
  const gap = usable / (count - 1);
  return 55 + gap * index;
}

function nodesForGraph(graph) {
  const packageNode = [{ id: graph.component, title: graph.component.split('/').at(-1), subtitle: 'PACKAGE VERSION' }];
  const builds = graph.builds.slice(0, MAX_GRAPH_NODES).map((row) => ({
    id: row.id,
    title: row.id,
    subtitle: `Commit ${truncate(row.commit_sha, 18)}`,
    source: row,
  }));
  const images = graph.images.slice(0, MAX_GRAPH_NODES).map((row) => ({
    id: row.digest,
    title: row.name,
    subtitle: truncate(row.digest, 25),
    source: row,
  }));
  const workloads = graph.workloads.slice(0, MAX_GRAPH_NODES).map((row) => ({
    id: `${row.namespace}/${row.name}`,
    title: row.name,
    subtitle: `${row.namespace} · ${row.status}`,
    source: row,
  }));
  return { packageNode, builds, images, workloads };
}

function makeLinks(left, right, relation) {
  if (!left.length || !right.length) return [];
  if (relation === 'package-build') return left.flatMap((source) => right.map((target) => [source, target]));
  if (relation === 'build-image') {
    const matched = left.flatMap((source) => {
      const digests = source.source?.image_digests?.length ? source.source.image_digests : [source.source?.image_digest].filter(Boolean);
      const targets = digests.length ? right.filter((target) => digests.includes(target.id)) : [];
      return targets.map((target) => [source, target]);
    });
    return matched.length ? matched : (right.length === 1 ? left.map((source) => [source, right[0]]) : []);
  }
  if (relation === 'image-workload') {
    const matched = right.flatMap((target) => {
      const digest = target.source?.image_digest;
      const sources = digest ? left.filter((source) => source.id === digest) : [];
      return sources.map((source) => [source, target]);
    });
    return matched.length ? matched : (left.length === 1 ? right.map((target) => [left[0], target]) : []);
  }
  return [];
}

export default function BlastRadiusGraph({ graph, onSelectNode, selectedNodeId }) {
  const columns = nodesForGraph(graph);
  const packageNode = columns.packageNode.map((node, index) => ({ ...node, x: COLUMN_X.package, y: stackY(index, 1) }));
  const builds = columns.builds.map((node, index) => ({ ...node, x: COLUMN_X.builds, y: stackY(index, columns.builds.length) }));
  const images = columns.images.map((node, index) => ({ ...node, x: COLUMN_X.images, y: stackY(index, columns.images.length) }));
  const workloads = columns.workloads.map((node, index) => ({ ...node, x: COLUMN_X.workloads, y: stackY(index, columns.workloads.length) }));

  const links = [
    ...makeLinks(packageNode, builds, 'package-build'),
    ...makeLinks(builds, images, 'build-image'),
    ...makeLinks(images, workloads, 'image-workload'),
  ];
  const renderedNodes = [
    ...packageNode.map((node) => ({ ...node, kind: 'package' })),
    ...builds.map((node) => ({ ...node, kind: 'build' })),
    ...images.map((node) => ({ ...node, kind: 'image' })),
    ...workloads.map((node) => ({ ...node, kind: 'workload' })),
  ];
  const headings = [['package', 'Package', 1], ['builds', 'Builds', graph.counts.builds], ['images', 'Images', graph.counts.images], ['workloads', 'Workloads', graph.counts.workloads]];
  const glyph = {
    package: 'M-13-10h26v20h-26zM-13-4h26',
    build: 'M-12-11h24v6h-24zM-12-3h24v6h-24zM-12 5h24v6h-24z',
    image: 'M0-13 12-6v12L0 13-12 6V-6zM-12-6 0 1 12-6M0 1v12',
    workload: 'M-10 9a6 6 0 0 1 0-12 9 9 0 0 1 17-3 7.500 7.500 0 0 1 2 15z',
  };
  const pick = (node) => onSelectNode?.({ kind: node.kind, id: node.id, title: node.title, details: node.source || { purl: graph.component } });

  return (
    <div className="blast-graph-scroll">
      <svg className="blast-graph-svg" viewBox="0 0 1180 580" role="group" aria-label="Blast radius from package to builds, images and workloads">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 10 5 0 10z" fill="#ff4d3d"/></marker>
          <pattern id="grid" width="70" height="70" patternUnits="userSpaceOnUse"><path d="M70 0H0V70" fill="none" stroke="#222b37"/></pattern>
        </defs>
        <rect width="1180" height="580" fill="url(#grid)"/>
        {headings.map(([key, label, count]) => <text key={key} x={COLUMN_X[key]} y="22" textAnchor="middle" className="graph-column-label">{label} ({count})</text>)}
        {links.map(([from, to], i) => {
          const x1 = from.x + 40, y1 = from.y + 38, x2 = to.x - 42, y2 = to.y + 38, mid = (x1 + x2) / 2;
          return <path key={`${from.id}-${to.id}-${i}`} d={`M${x1} ${y1}C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`} className="graph-link" markerEnd="url(#arrow)"/>;
        })}
        {links.map(([from, to], i) => {
          const x1 = from.x + 40, y1 = from.y + 38, x2 = to.x - 42, y2 = to.y + 38, mid = (x1 + x2) / 2;
          return <circle key={`pulse-${i}`} r="4" className="packet"><animateMotion dur="1.8s" begin={`${(i % 5) * 0.35}s`} repeatCount="indefinite" path={`M${x1} ${y1}C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`}/></circle>;
        })}
        {renderedNodes.map((node, i) => {
          const key = `${node.kind}:${node.id}`;
          return <g key={key} transform={`translate(${node.x} ${node.y + 38})`}>
            <g role="button" tabIndex="0" aria-label={`Inspect ${node.kind}: ${node.title}`} className={`kn kn-${node.kind} ${selectedNodeId === key ? 'selected' : ''}`} style={{ animationDelay: `${i * 70}ms` }}
              onClick={() => pick(node)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); pick(node); } }}>
              {node.kind === 'package' && <>{[0, 0.7, 1.4].map((delay) => <circle key={delay} r="36" className="ripple"><animate attributeName="r" values="36;80" dur="2.1s" begin={`${delay}s`} repeatCount="indefinite"/><animate attributeName="opacity" values=".9;0" dur="2.1s" begin={`${delay}s`} repeatCount="indefinite"/></circle>)}<circle r="46" className="pulse"/></>}
              <circle r="34" className="disc"/>
              <path d={glyph[node.kind]} className="glyph"/>
              <text y="56" textAnchor="middle" className="graph-node-title">{truncate(node.title, 26)}</text>
              <text y="72" textAnchor="middle" className="graph-node-subtitle">{truncate(node.subtitle, 30)}</text>
            </g>
          </g>;
        })}
        {(!columns.builds.length || !columns.images.length || !columns.workloads.length) && <text x="590" y="570" textAnchor="middle" className="graph-note">Some relationship layers have no records in the returned graph.</text>}
      </svg>
    </div>
  );
}
