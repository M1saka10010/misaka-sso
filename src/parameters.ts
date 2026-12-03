// Protocol and form fields in this service are single-valued.
export function hasDuplicateParameters(params:URLSearchParams):boolean {
  const seen=new Set<string>();
  let duplicate=false;
  params.forEach((_value,key)=>{
    if(seen.has(key)) duplicate=true;
    seen.add(key);
  });
  return duplicate;
}
