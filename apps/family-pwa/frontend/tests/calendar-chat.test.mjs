import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'vite';

const server = await createServer({server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom'});
after(() => server.close());
const {scheduleQuestion, scheduleAnswer} = await server.ssrLoadModule('/src/calendarChat.ts');
const id='11111111-1111-1111-1111-111111111111';
const base={schema_version:1,read_context:'22222222-2222-2222-2222-222222222222',as_of:'2026-03-07T14:00:00Z'};
const source={id,label:'Family',calendar_timezone:'America/New_York',week_start:1,today:'2026-03-07',supported_window_kinds:['day','week'],supported_ceilings:['freebusy','summary','details']};
const view=async()=>({...base,sources:[source]});
const agenda={...base,source_id:id,calendar_timezone:source.calendar_timezone,window:{start:'2026-03-08T05:00:00Z',end:'2026-03-09T04:00:00Z'},items:[],page:{state:'complete'}};
const answer=(read,signal=new AbortController().signal)=>scheduleAnswer(scheduleQuestion('what do i have tomorrow'),{view,read},signal);
test('only route standalone calendar reads',()=>{
  for (const q of ['what do i have tomorrow','What do I have tomorrow?', 'What’s on my calendar tomorrow?', 'What do we have scheduled for tomorrow?', 'show me my schedule tomorrow']) assert.equal(scheduleQuestion(q),'tomorrow');
  assert.equal(scheduleQuestion('what do I have this week'),'this week');
  assert.equal(scheduleQuestion('what do i have on my calendar today?'),'today');
  for (const question of ['What does next week look like?', 'Next week', 'And next week?', 'How about next week?', 'What about next week?', "Show me next week’s calendar", 'Show me my calendar for next week', 'What events do I have next week?', 'What does my schedule look like next week?']) {
    assert.equal(scheduleQuestion(question, 'What do I have tomorrow?'), 'next week', question);
  }
  assert.equal(scheduleQuestion('Calendar','What does next week look like?'),'next week');
  assert.equal(scheduleQuestion('Calendar','My routines for next week'),'next week');
  assert.equal(scheduleQuestion('What about next week?','Show my tasks tomorrow'),null);
  assert.equal(scheduleQuestion('What does my Trello board look like next week?'),null);
  assert.equal(scheduleQuestion('What do I have today and tomorrow?'),null);
  for(const q of ['move a meeting tomorrow','show my tasks tomorrow','what do i have tomorrow and add a task', 'show today’s routines','what is on my home board tomorrow?']) assert.equal(scheduleQuestion(q),null);
});
test('uses server day with DST and only requests titles, sorted and localized',async()=>{
 const result=await answer(async request=>{
   assert.equal(request.chosenDate,'2026-03-08');
   assert.equal(request.kind,'day'); assert.equal(request.sourceId,id);assert.equal(request.ceiling,'summary');
   return {...agenda,items:[
    {id,busy:true,projection:'summary',title:'Practice',span:{kind:'timed',start:'2026-03-08T16:00:00Z',end:'2026-03-08T18:00:00Z',event_timezone:'UTC'}},
    {id:base.read_context,busy:true,projection:'summary',title:'Away game',span:{kind:'date',start:'2026-03-08',end_exclusive:'2026-03-09'}}]};
 });
 assert.match(result,/Sun, Mar 8.*\nAll day — Away game\n12:00 PM — Practice/);
});
test('unavailable, denied, cancelled and wrong-date reads never imply an empty day',async()=>{
 assert.match(await answer(async()=>agenda),/^No events/);
 for(const status of [401,403,503])await assert.rejects(answer(async()=>{throw {status}}),e=>e.status===status);
 await assert.rejects(answer(async()=>({...agenda,window:{...agenda.window,end:'2026-03-10T04:00:00Z'}})));
 const abort=new AbortController();
 await assert.rejects(answer(async()=>{abort.abort();return agenda},abort.signal));
});
test('does not echo excess data or choose among multiple calendars',async()=>{
 await assert.rejects(answer(async()=>({...agenda,items:[{id,projection:'details',busy:true,title:'Unexpected',description:'Private',location:null,span:{kind:'date',start:'2026-03-08',end_exclusive:'2026-03-09'}}]})));
 const many=await scheduleAnswer('tomorrow',{view:async()=>({...base,sources:[source,{...source,id:base.read_context}]}),read:()=>assert.fail()},new AbortController().signal);
 assert.match(many,/choose/);
});
test('rolls dates across years and handles next week', async()=>{
 for (const [period,chosenDate] of [['tomorrow','2027-01-01'],['next week','2027-01-07']]){
 const day=period==='tomorrow';
 const reply=await scheduleAnswer(period,{view:async()=>({...base,sources:[{...source,today:'2026-12-31'}]}),read:async intent=>{
   assert.equal(intent.chosenDate,chosenDate); assert.equal(intent.kind,day?'day':'week');
   return {...agenda,window:day?{start:'2027-01-01T05:00:00Z',end:'2027-01-02T05:00:00Z'}:{start:'2027-01-04T05:00:00Z',end:'2027-01-11T05:00:00Z'}};
 }},new AbortController().signal);
 assert.match(reply,/No events/);
 }
});
