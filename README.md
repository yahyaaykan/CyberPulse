# CyberPulse: NER & Threat Intelligence Extractor

## 1. Proje Özeti
Bu çalışma, ham siber güvenlik verilerini (log kayıtları, tehdit raporları, siber haberler) anlamlandırarak kritik varlıkları (Entity) ayıklayan ve otomatik risk analizi sunan bir NLP uygulamasıdır. **Gemini 3 Flash** mimarisinin Zero-Shot NER yeteneklerini kullanarak, geleneksel Regex tabanlı yöntemlerin ötesinde anlamsal bir çıkarım sağlar.

## 2. Teknik Altyapı ve Model Seçimi
Projenin "beyni" olarak Gemini 3 Flash modeli seçilmiştir. Seçim nedenleri:
- **Hız ve Düşük Gecikme**: 4. sınıf bitirme projelerinde ve gerçek zamanlı analizlerde gereken hızı sağlar.
- **Structured Output (JSON)**: Modelin `application/json` modunda çalışması, Antigravity backend mimarisine hatasız veri aktarımı sağlar.
- **Siber Güvenlik Uzmanlığı**: Model, devasa eğitim verisi sayesinde CVE kodları, malware aileleri ve saldırı vektörleri (TTPs) konusunda derin bilgiye sahiptir.

## 3. Mimari ve İş Akışı (Pipeline)
1.  **Veri Girişi**: Antigravity UI üzerinden kullanıcı ham metni sisteme yükler.
2.  **NER Katmanı**: Gemini 3 Flash, metindeki şu varlıkları cımbızla çeker:
    - **IOCs**: IP Adresleri, Domainler, Portlar.
    - **Teknik Tanımlayıcılar**: CVE Kodları (Örn: CVE-2021-44228).
    - **Tehdit Aktörleri**: Malware isimleri (Örn: WannaCry, Emotet).
3.  **Risk Skorlama**: Tespit edilen varlıkların ciddiyetine göre (Örn: Kritik port açığı veya bilinen bir ransomware izi) dinamik bir risk skoru (**0-10**) hesaplanır.
4.  **Aksiyon Planı**: Model, tespit edilen sızıntıya karşı kapatılması gereken portları veya uygulanması gereken yamaları (Mitigation steps) önerir.

## 4. Kullanılan Teknolojiler
- **Platform**: Antigravity
- **Model**: Gemini 3 Flash API
- **Dil**: Python / Javascript (Frontend Logic)
- **Veri Formatı**: JSON (Structured Data Extraction)

---
*Bu proje, **Bitlis Eren Üniversitesi Bilgisayar Mühendisliği** kapsamında geliştirilen bir NLP çalışmasıdır. Sibervatan eğitimlerinde edinilen siber güvenlik perspektifi, modern yapay zeka teknikleriyle (Zero-Shot Learning) birleştirilmiştir.*
