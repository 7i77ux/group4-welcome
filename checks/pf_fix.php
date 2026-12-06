<?php
/*
 * Group 4: changes on pfSense (2.7.2) asked by checks/state_siem.sh on the SIEM, one at a time, each confirmed there.
 * The SIEM uploads this file with Diagnostics > Command Prompt > Upload File and runs it with Execute Shell Command:
 *   php /tmp/pf_fix.php rule      block DMZ -> This Firewall, TCP 80-443 (the web configurator), at the top of the DMZ rules, once
 *   php /tmp/pf_fix.php agents IP pass DMZ -> IP (the SIEM), TCP 1514-1515 only (Wazuh agents), at the top of the DMZ rules, once
 *   php /tmp/pf_fix.php password  new password of admin, read from /tmp/pf_newpw (the file is deleted at once)
 *   php /tmp/pf_fix.php show      the first rules of the DMZ as stored in the configuration
 * It uses the same functions as the pages Firewall > Rules and System > User Manager. Every change goes through
 * write_config(), so it is listed in Diagnostics > Backup & Restore > Config History and can be restored from there.
 */
require_once("globals.inc");
require_once("config.inc");
require_once("functions.inc");
require_once("util.inc");
require_once("pfsense-utils.inc");
require_once("filter.inc");
require_once("auth.inc");

$who = "Group 4, state_siem.sh from 10.4.1.5";
$descr = "Group 4: DMZ may not reach the web configurator";
$action = $argv[1] ?? "";

/* the DMZ interface: description DMZ or address 10.4.2.1 (opt1 on our pfSense) */
function dmz_if() {
	foreach (config_get_path('interfaces', []) as $k => $ifc) {
		if (strtoupper($ifc['descr'] ?? '') === 'DMZ' || ($ifc['ipaddr'] ?? '') === '10.4.2.1') {
			return $k;
		}
	}
	return '';
}

switch ($action) {
case 'rule':
	$if = dmz_if();
	if ($if === '') {
		echo "NOT DONE: no DMZ interface (description DMZ or address 10.4.2.1) in the configuration\n";
		exit(1);
	}
	$rules = config_get_path('filter/rule', []);
	foreach ($rules as $r) {
		if (($r['descr'] ?? '') === $descr) {
			echo "ALREADY PRESENT on {$if}\n";
			exit(0);
		}
	}
	$new = array();
	$new['tracker'] = (int)microtime(true);
	$new['type'] = 'block';
	$new['interface'] = $if;
	$new['ipprotocol'] = 'inet';
	$new['protocol'] = 'tcp';
	$new['source'] = array('network' => $if);
	$new['destination'] = array('network' => '(self)', 'port' => '80-443');
	$new['log'] = true;
	$new['descr'] = $descr;
	$new['created'] = make_config_revision_entry(null, $who);
	/* on top, as the "Add" button with the arrow up (after = -1) of firewall_rules_edit.php */
	array_splice($rules, 0, 0, array($new));
	$seps = config_get_path('filter/separator/' . strtolower($if), []);
	if (!empty($seps)) {
		shift_separators($seps, -1);
		config_set_path('filter/separator/' . strtolower($if), $seps);
	}
	config_set_path('filter/rule', $rules);
	filter_rules_sort();
	write_config("{$who}: block {$if} (DMZ) -> This Firewall TCP 80-443 (web configurator)");
	filter_configure_sync();
	echo "RULE ADDED on {$if}\n";
	exit(0);

case 'agents':
	/* the Wazuh agents of the DMZ (welcome, ns1) enrol (1515) and send their events (1514) to the SIEM in the LAN;
	   everything else from the DMZ to the LAN stays blocked */
	$if = dmz_if();
	$siem = $argv[2] ?? '';
	$adescr = "Group 4: Wazuh agents from DMZ to SIEM";
	if ($if === '' || !is_ipaddrv4($siem)) {
		echo "NOT DONE: no DMZ interface, or no IPv4 address of the SIEM given\n";
		exit(1);
	}
	$rules = config_get_path('filter/rule', []);
	foreach ($rules as $r) {
		if (($r['descr'] ?? '') === $adescr) {
			echo "ALREADY PRESENT on {$if}\n";
			exit(0);
		}
	}
	$t = (int)microtime(true);
	$used = array_column($rules, 'tracker');
	while (in_array($t, $used)) {
		$t++;   /* unique even right after the rule of the action 'rule' */
	}
	$new = array();
	$new['tracker'] = $t;
	$new['type'] = 'pass';
	$new['interface'] = $if;
	$new['ipprotocol'] = 'inet';
	$new['protocol'] = 'tcp';
	$new['statetype'] = 'keep state';
	$new['source'] = array('network' => $if);
	$new['destination'] = array('address' => $siem, 'port' => '1514-1515');
	$new['descr'] = $adescr;
	$new['created'] = make_config_revision_entry(null, $who);
	array_splice($rules, 0, 0, array($new));
	$seps = config_get_path('filter/separator/' . strtolower($if), []);
	if (!empty($seps)) {
		shift_separators($seps, -1);
		config_set_path('filter/separator/' . strtolower($if), $seps);
	}
	config_set_path('filter/rule', $rules);
	filter_rules_sort();
	write_config("{$who}: pass {$if} (DMZ) -> {$siem} TCP 1514-1515 (Wazuh agents to the SIEM)");
	filter_configure_sync();
	echo "RULE ADDED on {$if}\n";
	exit(0);

case 'password':
	$f = '/tmp/pf_newpw';
	$pw = is_file($f) ? rtrim(file_get_contents($f), "\r\n") : '';
	@unlink($f);
	if (strlen($pw) < 12) {
		echo "PASSWORD NOT CHANGED: missing or shorter than 12 characters\n";
		exit(1);
	}
	$users = config_get_path('system/user', []);
	foreach ($users as $i => $u) {
		if (($u['name'] ?? '') === 'admin') {
			/* same order as system_usermanager.php */
			local_user_set_password($users[$i], $pw);
			local_user_set($users[$i]);
			config_set_path('system/user', $users);
			write_config("{$who}: new password of admin (W36)");
			echo "PASSWORD CHANGED\n";
			exit(0);
		}
	}
	echo "PASSWORD NOT CHANGED: user admin not found\n";
	exit(1);

case 'show':
	$if = dmz_if();
	$n = 0;
	foreach (config_get_path('filter/rule', []) as $r) {
		if (($r['interface'] ?? '') !== $if) {
			continue;
		}
		$src = $r['source']['network'] ?? ($r['source']['address'] ?? (isset($r['source']['any']) ? 'any' : '?'));
		$dst = $r['destination']['network'] ?? ($r['destination']['address'] ?? (isset($r['destination']['any']) ? 'any' : '?'));
		if (isset($r['destination']['not'])) {
			$dst = '!' . $dst;
		}
		printf("%-6s %-4s %s -> %s %s   %s\n", $r['type'] ?? 'pass', $r['protocol'] ?? 'any', $src, $dst,
		    $r['destination']['port'] ?? '', $r['descr'] ?? '');
		if (++$n >= 5) {
			break;
		}
	}
	exit(0);
}
echo "usage: php pf_fix.php rule|agents <address of the SIEM>|password|show\n";
exit(2);
