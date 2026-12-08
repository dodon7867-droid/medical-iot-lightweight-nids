// Upgrade the final WBS7 filter and WBS16 policy; preserve other local values.
import * as fs from 'fs';
const home='/opt/nids-response/';
let sample=fs.readfile(home+'config.example.json'),old=fs.readfile(home+'config.json');
if(!sample)die('Missing config.example.json');
let current=json(sample),cfg=old?json(old):current;
let changed=sprintf('%J',cfg.alert_grouping)!=sprintf('%J',current.alert_grouping)||cfg.login_ports==null||
    sprintf('%J',cfg.stage_accumulation)!=sprintf('%J',current.stage_accumulation)||cfg.settings_note!=current.settings_note;
if(old && changed && !fs.readfile(home+'config.pre-wbs16.json'))
    if(!fs.writefile(home+'config.pre-wbs16.json',old))die('Cannot back up old config');
cfg.alert_grouping=current.alert_grouping;
cfg.settings_note=current.settings_note;
if(cfg.login_ports==null)cfg.login_ports=current.login_ports;
cfg.stage_accumulation=current.stage_accumulation;
if(!old || changed) {
    if(!fs.writefile(home+'config.json.new',sprintf('%J\n',cfg))||!fs.rename(home+'config.json.new',home+'config.json'))
        die('Cannot update config.json');
    print('Applied WBS16 stage policy (backup: config.pre-wbs16.json when upgrading)\n');
}
