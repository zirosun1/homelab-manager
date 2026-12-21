(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.HomelabGraphState = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const columns = {host:0,docker_container:1,docker_network:2,service:3,npm_proxy_host:4,npm_redirection_host:4,npm_dead_host:4,domain:5};
  const copy = value => value == null ? value : JSON.parse(JSON.stringify(value));
  const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  function layout(nodes) {
    const groups = {};
    for (const node of nodes) (groups[node.type] ??= []).push(node);
    const positions = {};
    for (const [type, items] of Object.entries(groups)) {
      items.forEach((node, index) => { positions[node.id] = {x:(columns[type] ?? 6)*220+100,y:80+index*105}; });
    }
    return positions;
  }

  function renderMarkup(nodes, edges, selection) {
    const positions = layout(nodes);
    const selected = selection?.id;
    const selectedEdge = selection?.kind === 'edge' ? edges.find(edge => edge.id === selected) : null;
    const neighbors = new Set();
    if (selectedEdge) { neighbors.add(selectedEdge.source_node); neighbors.add(selectedEdge.target_node); }
    else if (selected) edges.filter(edge => edge.source_node === selected || edge.target_node === selected).forEach(edge => { neighbors.add(edge.source_node); neighbors.add(edge.target_node); });
    const edgeHtml = edges.filter(edge => positions[edge.source_node] && positions[edge.target_node]).map(edge => {
      const a = positions[edge.source_node], b = positions[edge.target_node];
      return `<line class="graph-edge conf-${escapeHtml(edge.confidence)} ${edge.manual ? 'manual-edge' : ''} ${selected === edge.id ? 'selected' : ''}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" data-edge="${escapeHtml(edge.id)}"/>`;
    }).join('');
    const nodeHtml = nodes.map(node => {
      const p = positions[node.id], short = node.name.length > 22 ? node.name.slice(0,20)+'…' : node.name;
      const selectedClass = selection?.kind === 'node' && selected === node.id ? 'selected' : '';
      return `<g class="graph-node state-${escapeHtml(node.state)} ${selectedClass} ${neighbors.has(node.id) ? 'neighbor' : ''}" transform="translate(${p.x-82} ${p.y-25})" data-node="${escapeHtml(node.id)}"><rect width="164" height="50" rx="9"/><text x="9" y="19">${escapeHtml(short)}</text><text x="9" y="38" fill="#9ba9c4">${escapeHtml(node.type)} · ${escapeHtml(node.state)}</text></g>`;
    }).join('');
    return {markup:edgeHtml+nodeHtml,positions};
  }

  function capture(selection, transform, filters) {
    return {selection:copy(selection),transform:copy(transform),filters:copy(filters)};
  }

  function sourceIdsForSelection(selection) {
    const object=selection.snapshot;
    if (selection.kind === 'edge') {
      if (object.source === 'docker') return ['docker_containers','docker_networks'];
      if (object.source === 'npm') return ['npm_proxy_hosts','npm_redirection_hosts','npm_dead_hosts'];
      if (object.source === 'correlation') return ['docker_containers','npm_proxy_hosts'];
      if (object.source === 'service_catalog') return ['service_catalog'];
      return [];
    }
    if (object.type === 'docker_container') return ['docker_containers'];
    if (object.type === 'docker_network') return ['docker_networks'];
    if (object.type === 'host') return ['docker_containers','docker_networks'];
    if (object.type === 'npm_proxy_host') return ['npm_proxy_hosts'];
    if (object.type === 'npm_redirection_host') return ['npm_redirection_hosts'];
    if (object.type === 'npm_dead_host') return ['npm_dead_hosts'];
    if (object.type === 'service') return ['service_catalog'];
    if (object.type === 'domain') return ['npm_proxy_hosts','npm_redirection_hosts','npm_dead_hosts','service_catalog'];
    return [];
  }

  function reconcileSelection(state, graph) {
    if (!state?.selection) return {selection:null,status:'none'};
    const selection=state.selection;
    const collection=selection.kind === 'edge' ? graph.edges : graph.nodes;
    const current=collection.find(item => item.id === selection.id);
    if (current) {
      const endpointsUnavailable=selection.kind==='edge' && [current.source_node,current.target_node].some(id=>graph.nodes.some(node=>node.id===id&&node.state==='source_unavailable'));
      const unavailable=current.state==='source_unavailable'||endpointsUnavailable;
      return {selection:{kind:selection.kind,id:selection.id,snapshot:copy(current)},status:unavailable?'temporarily_unavailable':'available'};
    }
    const required=sourceIdsForSelection(selection);
    const statuses=(graph.sources ?? []).filter(source => required.includes(source.id));
    if (statuses.some(source => source.status === 'unavailable' || source.status === 'partial')) {
      return {selection:{kind:selection.kind,id:selection.id,snapshot:copy(selection.snapshot)},status:'temporarily_unavailable'};
    }
    return {selection:null,status:'missing'};
  }

  function filterGraph(graph, filters) {
    const q=(filters.q ?? '').trim().toLowerCase();
    const matchingEdges=(graph.edges ?? []).filter(edge => (!filters.confidence || edge.confidence===filters.confidence) && (!filters.source || edge.source===filters.source) && (!q || edge.id.toLowerCase().includes(q) || edge.evidence.some(item => item.toLowerCase().includes(q))));
    const edgeEndpointIds=new Set(matchingEdges.flatMap(edge => [edge.source_node,edge.target_node]));
    const nodes=(graph.nodes ?? []).filter(node => (!filters.node_type || node.type===filters.node_type) && (!filters.state || node.state===filters.state) && (!filters.source || node.source===filters.source || edgeEndpointIds.has(node.id)) && (!q || node.id.toLowerCase().includes(q) || node.name.toLowerCase().includes(q) || JSON.stringify(node.metadata).toLowerCase().includes(q) || edgeEndpointIds.has(node.id)));
    const ids=new Set(nodes.map(node => node.id));
    return {...graph,nodes,edges:matchingEdges.filter(edge => ids.has(edge.source_node) && ids.has(edge.target_node))};
  }

  return {layout,renderMarkup,capture,reconcileSelection,filterGraph};
});
