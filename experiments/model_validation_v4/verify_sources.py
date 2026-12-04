import json
from pathlib import Path
import urllib.request
sources={
 'kaggle_metadata':'https://www.kaggle.com/api/v1/datasets/list?search=medsec-25',
 'crossref_metadata':'https://api.crossref.org/works/10.1109/BCCA66705.2025.11229535'}
result={'repository_data_readme':{'dataset_url':'https://www.kaggle.com/datasets/abdullah001234/medsec-25-iomt-cybersecurity-dataset','license_claim':'CC BY-SA 4.0','doi':'10.1109/BCCA66705.2025.11229535','csv_sha256':'8e9d838eb0a06f1a1c08f5d4a36b07fb9c11af7e81b6c8bf9dc59bceea3cfa94'}}
for key,url in sources.items():
    try:
        with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'MedSecProject/1.0 source-verification'}),timeout=15) as response:data=json.load(response)
        if key=='kaggle_metadata':
            entries=[r for r in data if r.get('ref')=='abdullah001234/medsec-25-iomt-cybersecurity-dataset']
            result[key]={'url':url,'matched':[{'ref':r.get('ref'),'title':r.get('title'),'licenseName':r.get('licenseName'),'license':r.get('license'),'lastUpdated':r.get('lastUpdated')}for r in entries],'verified':bool(entries)}
        else:
            m=data['message'];result[key]={'url':url,'title':m.get('title'),'author':m.get('author'),'DOI':m.get('DOI'),'container-title':m.get('container-title'),'published':m.get('published'),'page':m.get('page'),'license':m.get('license'),'verified':True}
    except Exception as error:result[key]={'url':url,'verified':False,'failure_type':type(error).__name__}
output=Path(__file__).resolve().with_name('source_verification.json');output.write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,ensure_ascii=False))
