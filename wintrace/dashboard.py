"""Summarize scan coverage without interpreting absent data as zero risk."""
def summarize(report):
    keys=('risk','warnings','processes','connections','signatures','coverage')
    result={k:'—' for k in keys}; result.update(risk_value=None,incomplete=True)
    if report is None: return result
    sections=report.get('sections',{}); risk=report.get('risk',{}); cov=risk.get('signature_coverage',{})
    for k in ('processes','connections'):
        s=sections.get(k,{})
        if s.get('status') in ('ok','partial'): result[k]=str(len(s.get('rows',[])))+('+' if s['status']=='partial' else '')
    if 'score' in risk:
        result['risk_value']=max(0,min(100,int(risk['score']))); result['risk']=f"{result['risk_value']}/100"
        result['warnings']=str(risk.get('findings','—'))
    if 'checked' in cov and 'total' in cov: result['signatures']=f"{cov['checked']}/{cov['total']}"
    expected=('processes','connections','services','drivers','startup','history','tasks','findings','timeline')
    good=sum(sections.get(k,{}).get('status')=='ok' for k in expected)
    result['coverage']=f'{good}/{len(expected)}'; result['incomplete']=good!=len(expected) or bool(risk.get('incomplete'))
    return result
