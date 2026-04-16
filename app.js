const knowledgeBase = {
    malwares: {
        'WannaCry': { severity: 9, action: 'İstila edilen ağ segmentlerini izole edin ve MS17-010 yamasını uygulayın.' },
        'Emotet': { severity: 8, action: 'Tam EDR taraması yapın ve kimlik bilgilerini sıfırlayın.' },
        'Pegasus': { severity: 10, action: 'Etkilenen donanımları değiştirin; ulusal siber güvenlik merkezi ile iletişime geçin.' },
        'Log4j': { severity: 10, action: 'Apache Log4j kütüphanesini acilen v2.17.1 sürümüne güncelleyin.' },
        'LockBit': { severity: 9, action: 'Çevrimdışı yedeklerden geri yükleme yapın ve giriş noktalarını izole edin.' }
    },
    attacks: {
        'DDoS': { severity: 7, action: 'Cloudflare/Akamai anti-DDoS korumalarını etkinleştirin.' },
        'Phishing': { severity: 6, action: 'Kullanıcı şifrelerini sıfırlayın ve güvenlik farkındalığı eğitimi düzenleyin.' },
        'SQL Injection': { severity: 8, action: 'Girdileri sanitize edin ve prepared statement kullanın (WAF engellemesi).' },
        'Brute Force': { severity: 5, action: 'Hız Sınırlama (Rate Limiting) ve Hesap Kilitleme politikalarını etkinleştirin.' },
        'Ransomware': { severity: 9, action: 'SMBv1 protokolünü devre dışı bırakın ve yanal hareketleri kontrol edin.' }
    }
};

const patterns = {
    ips: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    cves: /CVE-\d{4}-\d{4,}/gi,
    ports: /\bport\s*:?\s*(\d{1,5})\b|(?<=\s):(\d{1,5})\b/gi
};

document.getElementById('analyzeBtn').addEventListener('click', () => {
    const text = document.getElementById('inputText').value;
    if (!text.trim()) return;

    // Show result cards
    ['resultCard', 'entityCard', 'actionCard'].forEach(id => {
        document.getElementById(id).style.display = 'block';
    });

    const results = analyze(text);
    renderResults(results);
});

function analyze(text) {
    const entities = {
        ips: [...new Set(text.match(patterns.ips) || [])],
        cves: [...new Set(text.match(patterns.cves) || [])],
        ports: [],
        malwares: [],
        attack_types: []
    };

    // Port extraction
    const portMatches = text.matchAll(patterns.ports);
    for (const match of portMatches) {
        const port = match[1] || match[2];
        if (port && parseInt(port) <= 65535 && parseInt(port) > 10) {
            entities.ports.push(port);
        }
    }
    entities.ports = [...new Set(entities.ports)];

    // Knowledge base matching
    Object.keys(knowledgeBase.malwares).forEach(m => {
        if (new RegExp('\\b' + m + '\\b', 'i').test(text)) entities.malwares.push(m);
    });
    Object.keys(knowledgeBase.attacks).forEach(a => {
        if (new RegExp('\\b' + a + '\\b', 'i').test(text)) entities.attack_types.push(a);
    });

    // Scoring
    let baseScores = [];
    entities.malwares.forEach(m => baseScores.push(knowledgeBase.malwares[m].severity));
    entities.attack_types.forEach(a => baseScores.push(knowledgeBase.attacks[a].severity));
    
    let riskScore = 1.0;
    if (baseScores.length > 0) {
        riskScore = Math.max(...baseScores);
        if (entities.cves.length > 0 || entities.ips.length > 0) riskScore = Math.min(10.0, riskScore + 0.5);
    } else if (entities.cves.length > 0) {
        riskScore = 7.5; // Zafiyet taraması / raporu
    } else if (entities.ips.length > 0 || entities.ports.length > 0) {
        riskScore = 4.5; // Şüpheli trafik
    }
    
    let level = "GÜVENLİ";
    if (riskScore >= 9) level = "KRİTİK";
    else if (riskScore >= 7) level = "YÜKSEK";
    else if (riskScore >= 4) level = "ORTA";
    else if (riskScore > 1) level = "DÜŞÜK";

    // Mitigation steps
    let steps = [];
    if (riskScore > 1.5 || entities.malwares.length > 0 || entities.attack_types.length > 0) {
        steps.push("Şüpheli trafik için logları derinlemesine inceleyin.");
    } else {
        steps.push("Herhangi bir tehdit tespit edilmedi. Sistem güvenli görünüyor.");
    }
    entities.malwares.forEach(m => steps.push(knowledgeBase.malwares[m].action));
    entities.attack_types.forEach(a => steps.push(knowledgeBase.attacks[a].action));
    if (text.toLowerCase().includes('log4j') || text.toLowerCase().includes('cve-2021-44228')) {
        steps.push("Apache Log4j kütüphanesini acilen v2.17.1 sürümüne güncelleyin.");
    }

    return {
        entities,
        riskScore: riskScore.toFixed(1),
        riskLevel: level,
        steps: [...new Set(steps)]
    };
}

function renderResults(res) {
    // Score
    const scoreEl = document.getElementById('riskScore');
    const levelEl = document.getElementById('riskLevel');
    const meterEl = document.getElementById('riskMeter');

    scoreEl.innerText = res.riskScore;
    levelEl.innerText = res.riskLevel;

    // Remove old classes
    const levelMap = { "KRİTİK": "critical", "YÜKSEK": "high", "ORTA": "medium", "DÜŞÜK": "low", "GÜVENLİ": "low" };
    const levelClass = levelMap[res.riskLevel] || "low";
    
    meterEl.className = 'risk-meter ' + levelClass;
    scoreEl.className = 'risk-value ' + levelClass;

    // Summary
    const totalThreats = res.entities.malwares.length + res.entities.attack_types.length + res.entities.cves.length;
    document.getElementById('summaryText').innerText = 
        `Analiz başarıyla tamamlandı. ${res.entities.ips.length} adet ağ göstergesi (IOC) ve ${totalThreats} adet teknik tehdit unsuru tespit edildi. ` +
        `Tespit edilen bulgular, sisteminiz için ${res.riskLevel} seviyesinde bir risk oluşturmaktadır.`;

    // Entities
    const listEl = document.getElementById('entitiesList');
    listEl.innerHTML = '';
    
    const categories = [
        { key: 'ips', label: 'IP Adresleri' },
        { key: 'ports', label: 'Portlar' },
        { key: 'cves', label: 'CVE Kodları' },
        { key: 'malwares', label: 'Zararlı Yazılım (Malware)' },
        { key: 'attack_types', label: 'Saldırı Türü' }
    ];

    categories.forEach(cat => {
        if (res.entities[cat.key].length > 0) {
            const div = document.createElement('div');
            div.className = 'entity-group';
            div.innerHTML = `<h4>${cat.label}</h4>`;
            res.entities[cat.key].forEach(val => {
                div.innerHTML += `<span class="entity-tag">${val}</span>`;
            });
            listEl.appendChild(div);
        }
    });

    // Steps
    const stepsEl = document.getElementById('actionCard');
    const stepsListEl = document.getElementById('stepsList');
    stepsListEl.innerHTML = '';
    
    res.steps.forEach(s => {
        const li = document.createElement('li');
        li.innerText = s;
        stepsListEl.appendChild(li);
    });
}
