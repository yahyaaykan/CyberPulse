import re
import json
import sys

class CyberPulseEngine:
    """
    Advanced Cyber Threat NER Engine
    Refined for Bitlis Eren University graduation project specs.
    """
    def __init__(self):
        # Enhanced patterns
        self.patterns = {
            'ips': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'cves': r'CVE-\d{4}-\d{4,}',
            'ports': r'(?i)\bport\s*:?\s*(\d{1,5})\b|(?<=\s):(\d{1,5})\b',
            'domains': r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'
        }
        
        # Cyber Intelligence Knowledge Base (Mimicking Zero-Shot Learning)
        self.knowledge_base = {
            'malwares': {
                'WannaCry': {'severity': 9, 'action': 'Ağ segmentlerini izole edin ve MS17-010 yamasını uygulayın.'},
                'Emotet': {'severity': 8, 'action': 'Tam EDR taraması yapın ve kimlik bilgilerini sıfırlayın.'},
                'Pegasus': {'severity': 10, 'action': 'Etkilenen donanımı değiştirin; ulusal siber güvenlik merkezi ile iletişime geçin.'},
                'Log4j': {'severity': 10, 'action': 'Apache Log4j kütüphanesini acilen v2.17.1 sürümüne güncelleyin.'},
                'LockBit': {'severity': 9, 'action': 'Çevrimdışı yedeklerden geri yükleme yapın ve giriş noktalarını izole edin.'}
            },
            'attacks': {
                'DDoS': {'severity': 7, 'action': 'Cloudflare/Akamai anti-DDoS korumalarını etkinleştirin.'},
                'Phishing': {'severity': 6, 'action': 'Kullanıcı şifrelerini sıfırlayın ve güvenlik farkındalığı eğitimi düzenleyin.'},
                'SQL Injection': {'severity': 8, 'action': 'Girdileri filtreleyin ve prepared statement kullanın (WAF engellemesi).'},
                'Brute Force': {'severity': 5, 'action': 'Hız sınırlama (Rate Limiting) ve hesap kilitleme politikalarını etkinleştirin.'},
                'Ransomware': {'severity': 9, 'action': 'SMBv1 protokolünü devre dışı bırakın ve yanal hareketleri kontrol edin.'}
            }
        }

    def extract_entities(self, text):
        entities = {
            'ips': list(set(re.findall(self.patterns['ips'], text))),
            'cves': list(set(re.findall(self.patterns['cves'], text, re.IGNORECASE))),
            'ports': [],
            'domains': list(set(re.findall(self.patterns['domains'], text))),
            'malwares': [],
            'attack_types': []
        }

        # Port extraction with flattening
        port_matches = re.findall(self.patterns['ports'], text)
        for match in port_matches:
            for group in match:
                if group and 1 <= int(group) <= 65535:
                    entities['ports'].append(group)
        entities['ports'] = list(set(entities['ports']))

        # Semantic extraction for Malwares/Attacks
        for m in self.knowledge_base['malwares'].keys():
            if re.search(r'\b' + re.escape(m) + r'\b', text, re.IGNORECASE):
                entities['malwares'].append(m)

        for a in self.knowledge_base['attacks'].keys():
            if re.search(r'\b' + re.escape(a) + r'\b', text, re.IGNORECASE):
                entities['attack_types'].append(a)
        
        return entities

    def calculate_results(self, entities, text):
        # Calculate dynamic risk score (0-10)
        base_scores = []
        for m in entities['malwares']:
            base_scores.append(self.knowledge_base['malwares'][m]['severity'])
        for a in entities['attack_types']:
            base_scores.append(self.knowledge_base['attacks'][a]['severity'])
        
        if entities['cves']:
            base_scores.append(9.5) # High severity for any CVE detected
            
        risk_score = max(base_scores) if base_scores else (2.0 if entities['ips'] else 0.0)
        
        # Action steps
        action_steps = ["Şüpheli trafik için logları inceleyin."]
        for m in entities['malwares']:
            action_steps.append(self.knowledge_base['malwares'][m]['action'])
        for a in entities['attack_types']:
            action_steps.append(self.knowledge_base['attacks'][a]['action'])
            
        if "Log4j" in text or "CVE-2021-44228" in text:
            action_steps.append("Apache Log4j kütüphanesini acilen v2.17.1 sürümüne güncelleyin.")

        # Summary
        risk_level = "GÜVENLİ"
        if risk_score >= 8: risk_level = "KRİTİK"
        elif risk_score >= 6: risk_level = "YÜKSEK"
        elif risk_score >= 4: risk_level = "ORTA"
        elif risk_score > 1: risk_level = "DÜŞÜK"

        return {
            "entities": entities,
            "risk_score": round(risk_score, 1),
            "risk_level": risk_level,
            "action_steps": list(set(action_steps))
        }

    def run(self, text):
        entities = self.extract_entities(text)
        return self.calculate_results(entities, text)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1], 'r', encoding='utf-8') as f:
            content = f.read()
    else:
        content = sys.stdin.read()
    
    engine = CyberPulseEngine()
    # Ensure stdout handles Turkish characters on Windows
    sys.stdout.reconfigure(encoding='utf-8')
    print(json.dumps(engine.run(content), indent=4, ensure_ascii=False))
