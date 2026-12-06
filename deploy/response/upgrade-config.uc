// WBS8 final alert settings only; all other local settings remain intact.
import * as fs from 'fs';
const home='/opt/nids-response/';
let sample=fs.readfile(home+'config.example.json'),old=fs.readfile(home+'config.json');
if(!sample)die('Missing config.example.json');
let current=json(sample),cfg=old?json(old):current;
let changed=sprintf('%J',cfg.alert_grouping)!=sprintf('%J',current.alert_grouping)||cfg.login_ports==null;
if(old && changed && !fs.readfile(home+'config.pre-wbs8-final.json'))
    if(!fs.writefile(home+'config.pre-wbs8-final.json',old))die('Cannot back up old config');
cfg.alert_grouping=current.alert_grouping;
cfg.settings_note=current.settings_note;
if(cfg.login_ports==null)cfg.login_ports=current.login_ports;
if(!old || changed) {
    if(!fs.writefile(home+'config.json.new',sprintf('%J\n',cfg))||!fs.rename(home+'config.json.new',home+'config.json'))
        die('Cannot update config.json');
    print('Applied final WBS8 alert settings (backup: config.pre-wbs8-final.json when upgrading)\n');
}
