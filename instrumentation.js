(() => {
  const emit = (kind, detail = {}) => {
    try {
      window.__dt_events.push({t:new Date().toISOString(),kind,detail});
    } catch (_) {}
  };
  window.__dt_events = [];
  const watched = ["click","pointerdown","pointerup","mousemove","keydown","keyup","input","change","scroll","touchstart"];
  const nativeAdd = EventTarget.prototype.addEventListener;
  let installingProbe = true;
  try {
    EventTarget.prototype.addEventListener = function(type, listener, options) {
      if (!installingProbe && watched.includes(String(type))) {
        emit("page_listener_registered", {event:String(type),target:this===window?"window":this===document?"document":(this.tagName||"element")});
      }
      return Reflect.apply(nativeAdd,this,[type,listener,options]);
    };
  } catch (_) {}
  for (const type of watched) {
    try { document.addEventListener(type,e=>emit("behavioral_event_observed",{event:type,target:e.target?.tagName||null}),{capture:true,passive:true}); } catch (_) {}
  }
  installingProbe = false;

  const wrap = (obj,name,category) => {
    try {
      const original=obj[name];
      if(typeof original!=="function") return;
      obj[name]=function(...args) {
        const destination = name === "open" && typeof args[1] === "string" ? args[1] : args[0];
        emit("api_call",{api:category+"."+name,destination:typeof destination==="string"?destination.slice(0,500):null});
        return Reflect.apply(original,this,args);
      };
    } catch (_) {}
  };
  wrap(window,"fetch","network");
  wrap(navigator,"sendBeacon","network");
  wrap(XMLHttpRequest.prototype,"open","xhr");
  try {
    const original=XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send=function(body) {
      emit("api_call",{api:"xhr.send",bodyType:body===null?"null":typeof body,bodyLength:typeof body==="string"?body.length:null});
      return Reflect.apply(original,this,arguments);
    };
  } catch (_) {}
  try {
    const OriginalIO=window.IntersectionObserver;
    if(OriginalIO) window.IntersectionObserver=new Proxy(OriginalIO,{construct(target,args){emit("viewability_signal",{api:"IntersectionObserver"});return Reflect.construct(target,args);}});
  } catch (_) {}
  try {
    const original=document.addEventListener;
    document.addEventListener=function(type,...rest) {
      if(type==="visibilitychange") emit("viewability_signal",{api:"Page Visibility",event:type});
      return Reflect.apply(original,this,[type,...rest]);
    };
  } catch (_) {}
  emit("instrumentation_ready",{version:"0.1.0"});
})();
