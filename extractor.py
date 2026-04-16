import re
import json
import sys

class CyberExtractor:
    def __init__(self):
        # Regex patterns
        self.patterns = {
            'ips': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'cves': r'CVE-\d{4}-\d{4,}',
            'ports': r'(?i)\bport\s*:?\s*(\d{1,5})\b|(?<=\s):(\d{1,5})\b'
        }
        
        # Keyword dictionaries (Multilingual TR/EN)
        self.malware_names = [
            'WannaCry', 'Emotet', 'Pegasus', 'Ryuk', 'TrickBot', 'Gh0st RAT', 
            'Cobalt Strike', 'Mimikatz', 'Log4j', 'Petya', 'NotPetya',
            'RedLine', 'AgentTesla', 'Remcos', 'Guploader'
        ]
        
        self.attack_types = {
            'DDoS': ['ddos', 'distributed denial of service', 'hizmet dışı bırakma'],
            'Phishing': ['phishing', 'oltalama', 'spear phishing'],
            'SQL Injection': ['sql injection', 'sqli', 'sql enjeksiyonu'],
            'Brute Force': ['brute force', 'kaba kuvvet', 'password guessing'],
            'Ransomware': ['ransomware', 'fidye yazılımı', 'crypto-malware'],
            'Zero-day': ['zero-day', '0-day', 'sıfırıncı gün'],
            'Man-in-the-Middle': ['mitm', 'man-in-the-middle', 'ortadaki adam'],
            'XSS': ['xss', 'cross-site scripting']
        }

    def extract(self, text):
        entities = {
            'ips': list(set(re.findall(self.patterns['ips'], text))),
            'cves': list(set(re.findall(self.patterns['cves'], text, re.IGNORECASE))),
            'ports': [],
            'malwares': [],
            'attack_types': []
        }

        # Extract Ports (handle multiple capturing groups)
        port_matches = re.findall(self.patterns['ports'], text)
        for match in port_matches:
            for group in match:
                if group:
                    entities['ports'].append(group)
        entities['ports'] = list(set(entities['ports']))

        # Extract Malwares
        for m in self.malware_names:
            if re.search(r'\b' + re.escape(m) + r'\b', text, re.IGNORECASE):
                entities['malwares'].append(m)

        # Extract Attack Types
        for name, synonyms in self.attack_types.items():
            for s in synonyms:
                if re.search(r'\b' + re.escape(s) + r'\b', text, re.IGNORECASE):
                    entities['attack_types'].append(name)
                    break
        
        return entities

    def calculate_risk(self, entities):
        score = "Low"
        reasons = []
        
        if "Ransomware" in entities['attack_types'] or "Zero-day" in entities['attack_types'] or entities['cves']:
            score = "Critical"
        elif entities['malwares'] or "DDoS" in entities['attack_types']:
            score = "High"
        elif entities['ips'] or entities['ports']:
            score = "Medium"
            
        return score

    def generate_summary(self, entities, risk):
        summary = f"Analysis detected {len(entities['ips'])} IP(s) and {len(entities['malwares'])} malware instance(s)."
        if entities['cves']:
            summary += f" Vulnerabilities found: {', '.join(entities['cves'])}."
        return summary

    def generate_action_steps(self, entities, risk):
        steps = ["Analyze logs for suspicious traffic."]
        
        if risk in ["Critical", "High"]:
            steps.append("Isolate affected network segments immediately.")
            steps.append("Identify and patch vulnerabilities (CVEs if listed).")
        
        if entities['ips']:
            steps.append(f"Block identified IPs: {', '.join(entities['ips'][:3])} on firewall.")
            
        if entities['malwares']:
            steps.append("Run full system scan with updated EDR/AV definitions.")
            
        return steps

    def run(self, text):
        entities = self.extract(text)
        risk = self.calculate_risk(entities)
        summary = self.generate_summary(entities, risk)
        action_steps = self.generate_action_steps(entities, risk)
        
        result = {
            "entities": entities,
            "risk_score": risk,
            "analysis_summary": summary,
            "action_steps": action_steps
        }
        return result

if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1], 'r', encoding='utf-8') as f:
            content = f.read()
    else:
        # Fallback for manual testing
        content = sys.stdin.read()
    
    extractor = CyberExtractor()
    print(json.dumps(extractor.run(content), indent=4, ensure_ascii=False))
