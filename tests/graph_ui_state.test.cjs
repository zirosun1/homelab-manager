const test = require('node:test');
const assert = require('node:assert/strict');
const {performance} = require('node:perf_hooks');
const state = require('../app/static/graph_ui_state.js');

test('captured filters, selection and viewport survive periodic refresh', () => {
  const selected={kind:'node',id:'container:a',snapshot:{id:'container:a',type:'docker_container',source:'docker'}};
  const transform={x:-240,y:75,k:2.4};
  const filters={node_type:'docker_container',state:'running',source:'',confidence:'probable',q:'api'};
  const saved=state.capture(selected,transform,filters);
  transform.x=0;filters.q='';
  const restored=state.capture(saved.selection,saved.transform,saved.filters);
  assert.deepEqual(restored,{selection:selected,transform:{x:-240,y:75,k:2.4},filters:{node_type:'docker_container',state:'running',source:'',confidence:'probable',q:'api'}});
});

test('selected object is refreshed, retained while its source is down, and cleared when truly gone', () => {
  const prior={kind:'node',id:'docker_container:local:c1',snapshot:{id:'docker_container:local:c1',name:'old name',type:'docker_container'}};
  const reappeared={nodes:[{id:prior.id,name:'new name',type:'docker_container'}],edges:[],sources:[{id:'docker_containers',status:'available'}]};
  let result=state.reconcileSelection({selection:prior},reappeared);
  assert.equal(result.status,'available');assert.equal(result.selection.snapshot.name,'new name');
  const down={nodes:[],edges:[],sources:[{id:'docker_containers',status:'unavailable'}]};
  result=state.reconcileSelection({selection:prior},down);
  assert.equal(result.status,'temporarily_unavailable');assert.equal(result.selection.id,prior.id);
  result=state.reconcileSelection({selection:prior}, {...down,sources:[{id:'docker_containers',status:'available'}]});
  assert.equal(result.status,'missing');assert.equal(result.selection,null);
  const retained={nodes:[{...prior.snapshot,state:'source_unavailable'}],edges:[],sources:[{id:'docker_containers',status:'unavailable'}]};
  result=state.reconcileSelection({selection:prior},retained);
  assert.equal(result.status,'temporarily_unavailable');
});

test('manual relationship markup is distinct from technical confidence', () => {
  const nodes=[{id:'a',type:'service',name:'<service>',state:'cataloged'},{id:'b',type:'docker_container',name:'backend',state:'running'}];
  const edges=[{id:'manual:1',source_node:'a',target_node:'b',type:'belongs_to',confidence:'confirmed',manual:true}];
  const {markup}=state.renderMarkup(nodes,edges,{kind:'edge',id:'manual:1'});
  assert.match(markup,/manual-edge/);assert.match(markup,/&lt;service&gt;/);
});

test('edge selection is refreshed with its latest evidence', () => {
  const selection={kind:'edge',id:'edge:1',snapshot:{id:'edge:1',source:'manual',evidence:['old'],manual:true}};
  const graph={nodes:[],edges:[{id:'edge:1',source:'manual',evidence:['updated'],manual:true}],sources:[]};
  const result=state.reconcileSelection({selection},graph);
  assert.equal(result.status,'available');assert.deepEqual(result.selection.snapshot.evidence,['updated']);
});

test('SVG markup generation scales across requested graph sizes', () => {
  const results=[];
  for (const count of [20,100,300,1000]) {
    const nodes=[{id:'host',type:'host',name:'Engine',state:'available'}];
    const edges=[];
    for (let i=0;i<count-1;i++) {
      const id=`docker_container:bench:c${i}`;
      nodes.push({id,type:'docker_container',name:`container-${i}`,state:'running'});
      edges.push({id:`auto:${i}`,source_node:id,target_node:'host',type:'runs_on',confidence:'confirmed',manual:false});
    }
    const started=performance.now();
    const {markup}=state.renderMarkup(nodes,edges,null);
    results.push({nodes:count,relationships:edges.length,markup_chars:markup.length,render_markup_ms:Number((performance.now()-started).toFixed(3))});
    assert.equal((markup.match(/data-node=/g)||[]).length,count);
    assert.equal((markup.match(/data-edge=/g)||[]).length,count-1);
  }
  console.log('graph-ui-benchmark '+JSON.stringify(results));
});
