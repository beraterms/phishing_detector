# PROJE RAPORU

## Kapak Sayfasi

**Proje Adi:** Phishing E-Posta Tespit Araci  
**Ders:** Python Programlama  
**Hazirlayan:** Berat Ermis  
**Ogrenci No:** [Ogrenci Numaraniz]  
**Danisman / Ogretim Elemani:** Ogr. Gor. Harun Cetin  
**Teslim Tarihi:** 10 Mart 2026

---

## Ozet

Bu projede, `.eml` formatindaki e-postalari analiz ederek mesajin guvenli, spam, supheli veya phishing olup olmadigini belirleyen kural tabanli bir masaustu uygulamasi gelistirilmistir. Sistem; e-posta govdesi, URL'ler ve header bilgileri uzerinden birden fazla sinyal toplamakta, bu sinyalleri agirlikli bir skor mekanizmasi ile birlestirmekte ve sonuc olarak kullaniciya yorumlanabilir bir risk raporu sunmaktadir.

Proje Python dili ile gelistirilmis, arayuz icin Tkinter kullanilmistir. Uygulama, hem kullanicinin elle girecegi e-posta metinlerini hem de `.eml` dosyalarini analiz edebilmektedir. Uygulamanin temel farki, karar mekanizmasinin kapali bir kutu olmamasi; aksine her sonucun URL, metin ve header katmanlarinda hangi bulgulara dayandiginin acikca gosterilmesidir.

Gelisim surecinde en zor kisim, yanlis alarm (false positive) ile kacirma (false negative) arasinda dengeli bir kalibrasyon kurmak olmustur. Bu nedenle sistem icinde `balanced` ve `strict` olmak uzere iki ayri analiz profili tasarlanmistir. Sonuc olarak ortaya, egitsel amacli oldugu kadar pratik kullanim senaryolarina da uyarlanabilecek bir phishing analiz araci cikmistir.

---

## Icindekiler

1. Giris  
2. Arka Plan  
3. Yontem ve Sistem Mimarisi  
4. Gelistirme ve Uygulama  
5. Sonuclar ve Tartisma  
6. Kaynakca

---

## 1. Giris

### 1.1 Problem Tanimi

E-posta halen en yaygin iletisim araclarindan biridir ve ayni zamanda en yaygin saldiri yuzeylerinden birini olusturmaktadir. Oltalama saldirilari, kullaniciyi sahte baglantilara yonlendirerek parola, kart bilgisi veya kurumsal kimlik bilgileri gibi kritik verileri ele gecirmeyi hedefler. Bu saldirilar bazen acikca kotu niyetli gorunse de, bazen de gercek kurumsal mesajlara cok benzeyen bicimlerde gelebilir.

Bu projede ele alinan temel problem, bir e-posta mesajinin icerigine ve teknik ozelliklerine bakarak onun ne kadar riskli oldugunu yorumlayabilen aciklanabilir bir yazilim gelistirmektir.

### 1.2 Motivasyon

Phishing tespiti konusunda makine ogrenmesi tabanli cok sayida yontem bulunmaktadir. Ancak bu yaklasimlarin cogu ya buyuk etiketli veri setlerine ihtiyac duymakta ya da neden belirli bir sonuca ulasildigini kullaniciya acik sekilde gostermemektedir. Bu projede daha anlasilir, kolay gelistirilebilir ve egitsel acidan takip edilebilir bir sistem kurmak hedeflenmistir.

Bu nedenle secilen yaklasim, yorumlanabilir kurallara dayanan, moduler ve GUI destekli bir Python uygulamasi gelistirmek olmustur.

### 1.3 Kapsam

Proje kapsaminda asagidaki ozellikler yer almaktadir:

- `.eml` dosyalarini okuma ve ayristirma
- E-posta govdesindeki URL'leri analiz etme
- Metin icerigindeki supheli ifadeleri ve spam sinyallerini tespit etme
- Header alanlarindaki uyumsuzluk ve dogrulama sonuclarini yorumlama
- Sonucu `SAFE`, `SPAM`, `SUSPICIOUS` veya `PHISHING` olarak siniflandirma
- Sonucu grafik arayuzde gosterme

### 1.4 Sinirlar

Bu proje tam kapsamli bir kurumsal guvenlik urunu degildir. Kural tabanli bir yapi kullandigi icin daha once gorulmemis saldiri senaryolarini kacirabilir. Dis kaynaklara bagli kontrollerin bir kismi ag baglantisina baglidir. Ayrica farkli veri setlerinde farkli kalibrasyonlar gerekebilir. Bu nedenle sistem, egitsel ve prototip seviyesinde bir phishing analiz araci olarak degerlendirilmelidir.

---

## 2. Arka Plan

Phishing tespitinde genellikle uc ana veri kaynagi kullanilir: mesaj icerigi, baglantilar ve teknik iletim basliklari.

### 2.1 Header Analizi

Bir e-posta header'i, mesajin hangi sunuculardan gectigini, kim tarafindan gonderildiginin beyan edildigini ve SPF, DKIM, DMARC gibi dogrulama mekanizmalarinin sonucunu icerir. Ozellikle `From`, `Return-Path` ve `Reply-To` alanlari arasindaki tutarsizliklar oltalama saldirilarinda sik gorulur.

### 2.2 URL Analizi

Phishing mesajlarinin en belirgin gostergelerinden biri, kullaniciyi sahte bir alana yonlendiren baglantilardir. Bu baglantilar; HTTP kullanimi, supheli uzanti, IP tabanli alan adi, marka taklidi, URL kisaltici veya asiri alt alan kullanimi gibi ozellikler tasiyabilir.

### 2.3 Metin ve Icerik Analizi

Mesaj govdesinde kullanilan dil de onemli bir gostergedir. "verify your account", "click here", "update your password" gibi kaliplar phishing senaryolarinda sikca kullanilir. Benzer sekilde spam mesajlarinda ilac, kumar, kredi, piyango veya agresif pazarlama anahtar kelimeleri daha baskin olabilir.

### 2.4 Neden Kural Tabanli Yaklasim?

Makine ogrenmesi yontemleri guclu olmakla birlikte, bu proje kapsaminda asagidaki nedenlerle kural tabanli tasarim tercih edilmistir:

- Karar surecinin kullaniciya aciklanabilir olmasi
- Harici veri seti ve egitim surecinin zorunlu olmamasi
- Python dersinin kapsamiyla daha uyumlu ve takip edilebilir bir yapi sunmasi
- Moduler gelistirmeye elverisli olmasi

---

## 3. Yontem ve Sistem Mimarisi

### 3.1 Genel Mimari

Sistem asagidaki modullerden olusmaktadir:

- `email_parser.py`
- `url_analyzer.py`
- `text_analyzer.py`
- `header_analyzer.py`
- `domain_reputation.py`
- `phishing_detector.py`
- `gui.py`

Calisma akisi asagidaki gibidir:

1. Kullanici ya `.eml` dosyasi yukler ya da e-posta icerigini elle girer.
2. `EmailParser`, mesaji header ve govde olarak ayirir.
3. URL, text ve header analiz modulleri ayri ayri calisir.
4. `PhishingDetector`, modullerden gelen skorlari agirlikli olarak birlestirir.
5. Sistem sonucu siniflandirir ve GUI uzerinde bulgularla birlikte gosterir.

### 3.2 Veri Yapilari

Proje icinde temel olarak su veri yapilari kullanilmistir:

- Liste: marka listeleri, supheli domain uzantilari, anahtar kelimeler, bulgular
- Sozluk: profil ayarlari, skor parametreleri
- Kume: tekrar eden IP veya URL'leri tekilleştirmek icin
- Nesneler: her analiz katmani kendi sinifi ile modellenmistir

### 3.3 Analiz Profilleri

Sistemde iki farkli analiz profili tanimlanmistir:

- `balanced`: gunluk kullanim icin daha temkinli ve daha az yanlis alarm ureten profil
- `strict`: veri seti testi veya daha agresif tarama senaryolari icin daha dusuk esikli profil

Bu yapi sayesinde ayni algoritma omurgasi korunurken farkli kullanim amaclarina gore siniflandirma davranisi degistirilebilmektedir.

### 3.4 Agirlikli Skor Mantigi

Toplam skor su formulle hesaplanir:

```text
Toplam Skor = (URL Skoru x 0.50) + (Text Skoru x 0.30) + (Header Skoru x 0.20)
```

Buna ek olarak `SPAM` skoru ayri hesaplanir. Boylece phishing seviyesi dusuk ama istenmeyen icerik tasiyan mesajlar icin farkli bir siniflama yapilabilir.

### 3.5 Sozde Kod

```text
Girdi: email_text, header_text

url_skoru = URL_Analiz(email_text)
text_skoru = Text_Analiz(email_text)
header_skoru = Header_Analiz(header_text)
spam_skoru = Spam_Sinyalleri(email_text, header_text)

toplam = 0.50 * url_skoru + 0.30 * text_skoru + 0.20 * header_skoru
toplam = Kalibrasyon(toplam, yardimci_sinyaller)

eger toplam phishing_esigi ustundeyse:
    sonuc = PHISHING
degilse eger toplam suspicious_esigi ustundeyse:
    sonuc = SUSPICIOUS
degilse eger spam_skoru spam_esigi ustundeyse:
    sonuc = SPAM
aksi halde:
    sonuc = SAFE
```

### 3.6 Kullanilan Teknolojiler

- Python
- Tkinter
- requests
- python-whois
- tldextract
- dnspython

---

## 4. Gelistirme ve Uygulama

### 4.1 Gelistirme Sureci

Projeye once temel bir phishing tespit mantigi kurularak baslanmistir. Ilk surumde e-posta govdesindeki URL'ler, phishing anahtar kelimeleri ve header uyumsuzluklari birbirinden bagimsiz moduller halinde tasarlanmistir. Daha sonra bu moduller tek bir karar motorunda birlestirilmistir.

Ardindan uygulamaya GUI eklenmis, `.eml` dosyasi yukleme ve analiz sonucu gorsellestirme ozellikleri tamamlanmistir. Sistem buyudukce, kararlarin tek bir sabit esik ile yonetilmesinin yeterli olmadigi gorulmus ve profil tabanli siniflandirma yapisina gecilmistir.

### 4.2 Karsilasilan Kritik Sorunlar

#### 4.2.1 `.eml` Ayristirma Sorunlari

Bazi veri setlerindeki e-postalar standart disi veya bozuk formatta oldugu icin parser tum header alanlarini dogru okuyamiyordu. Bu durum, bazi mesajlarin gereksiz sekilde dusuk riskli gorunmesine neden oldu. Sorun, ham veri uzerinden fallback parse mantigi eklenerek giderildi.

#### 4.2.2 Yanlis Alarm ve Kacirma Dengesi

Baslangicta sistem guvenli mesajlari fazla riskli gosterirken, bazi zararlilari da yeterince yuksek puanlayamiyordu. Ozellikle:

- Guvenilir Google altyapi linkleri
- OTP / verification code mailleri
- Pazarlama veya spam turu mesajlar

icin daha hassas ayrim yapmak gerekti. Bu nedenle:

- allowlist mantigi guclendirildi
- guvenilir altyapi alanlari icin URL kurallari yumusatildi
- phishing ve spam ayrimi netlestirildi
- `balanced` ve `strict` profilleri eklendi

#### 4.2.3 Ag Baglantisina Bagli Gecikmeler

Whois ve benzeri kontroller analiz sirasinda gecikmeye yol aciyordu. Bu nedenle uygulamada bu tur kontroller varsayilan olarak daha kontrollu kullanildi ve GUI tarafinda analiz arka planda calisacak sekilde duzenlendi.

### 4.3 Nesne Yonelimli Tasarim

Projede her analiz katmani bagimsiz bir sinif olarak tasarlanmistir. Bunun sagladigi avantajlar:

- Modulerlik
- Test edilebilirlik
- Ayri ayri gelistirilebilirlik
- Kodun okunabilirliginin artmasi

Ozellikle `PhishingDetector` sinifi, alt modullerden gelen verileri birlestiren merkezi karar noktasi olarak tasarlanmistir.

### 4.4 Uygulamanin Kullanimi

Kullanici arayuzu uzerinden profil secilir, `.eml` dosyasi yuklenir veya metin elle girilir. Sistem analiz sonunda:

- toplam risk skorunu
- siniflandirmayi
- URL, text, header ve spam alt skorlarini
- bulgu listesini

ekranda gosterir.

---

## 5. Sonuclar ve Tartisma

Bu proje sonucunda, e-posta mesajlarini tek bir belirtiye bakarak degil; icerik, baglanti ve teknik iletim bilgilerini birlikte yorumlayan calisir bir prototip elde edilmistir. Sistem, guvenli mesajlari tamamen zararlilardan ayirmada mutlak bir dogruluk vadetmese de, mesaji neden riskli buldugunu acikca gosterdigi icin egitsel ve pratik acidan yararli bir arac haline gelmistir.

Projenin en onemli ciktisi, phishing tespitinin sadece URL veya sadece anahtar kelime aramaktan ibaret olmadiginin gorulmesidir. Gercek dunyada guvenli e-postalarin da zaman zaman cok sayida baglanti, pazarlama ifadesi veya otomatik gonderim izi tasiyabildigi; buna karsilik kotu amacli mesajlarin bazen oldukca sade gorunebildigi anlasilmistir. Bu nedenle esik degerlerin ve kalibrasyonun dogrudan uygulamanin basarisini etkiledigi gozlenmistir.

`balanced` profil, gunluk kullanimda daha az yanlis alarm uretmek icin daha uygun bir yapi sunarken; `strict` profil, veri seti testlerinde veya daha agresif tarama ihtiyacinda daha yararli hale gelmektedir. Bu da projeye tek bir sabit davranis yerine baglama gore ayarlanabilen bir karar mekanizmasi kazandirmistir.

Gelecekte yapilabilecek gelistirmeler sunlardir:

- etiketli veri setleri ile hibrit veya makine ogrenmesi destekli siniflandirma
- ek dosya ve HTML yapisi uzerinden daha derin analiz
- loglama ve toplu raporlama ozellikleri
- test senaryolarinin otomatiklestirilmesi
- farkli dillerde phishing kaliplarinin genisletilmesi

Genel olarak bu proje, Python ile moduler, aciklanabilir ve gercek kullanim senaryolarina uyarlanabilir bir phishing e-posta analiz araci gelistirme hedefini yerine getirmistir.

---

## 6. Kaynakca

1. Python Software Foundation, *Python 3 Documentation*. https://docs.python.org/3/  
2. RFC 5322, *Internet Message Format*. https://datatracker.ietf.org/doc/html/rfc5322  
3. requests kutuphanesi dokumantasyonu. https://requests.readthedocs.io/  
4. python-whois kutuphanesi. https://pypi.org/project/python-whois/  
5. tldextract kutuphanesi. https://pypi.org/project/tldextract/  
6. Tkinter resmi Python dokumantasyonu. https://docs.python.org/3/library/tkinter.html  
7. Apache SpamAssassin Public Corpus. https://spamassassin.apache.org/old/publiccorpus/  
8. Nazario Phishing Corpus. https://monkey.org/~jose/phishing/  
9. EPVME Dataset. https://github.com/sunknighteric/EPVME-Dataset  
