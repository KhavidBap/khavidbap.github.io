---
title: (VN) LearningVN CTF (Code Toàn Bug) - Misc & Web
published: 2026-11-25
description: 'Writeup cho tất cả các challenge thuộc mảng Misc và Web trên platform LearningVN CTF'
image: ''
tags: [Vietnamese, Miscellaneous, Web]
category: 'Writeup'
draft: false 
lang: ''
---

> ***Vì có quá nhiều challenge nên mình sẽ quyết định chia writeup này thành 3 phần***

# [Link tới platform](https://ctf.learningvn.com)

> *Sau bao nhiêu cuộc chinh chiến lớn, đại đa số với "tư bản"* (và một số cuộc thi CTF mình bị ép tham gia 🥲)*, mình quyết định tự ôn tập lại bằng cách giải bài trên platform này. Đây đồng thời là một lần mình ôn tập với bản thân, cũng là một guideline để cho các bạn mới biết/tập chơi CTF có thể có một số công cụ hiệu quả để có thể giải các challenge khó hơn.*

# (MISC) Buy and Buy - 30 points

![game10_console](buyandbuy_1.png)

Test thử chương trình để xem chương trình hoạt động ra sao.
![game10_winning](buyandbuy_2.png)

Nhưng mà nếu chỉ có brute-force ra như thế thì cũng không hiểu được tại sao lại có thể ra flag đó. Thật ra có một tool để làm điều này.

Để ý rằng app có icon là Python app, hoặc cụ thể hơn là [PyInstaller](https://pyinstaller.org/en/stable/), nên chúng ta có thể dùng web tên [Decompiler](https://www.decompiler.com/pyinstaller) để có thể decompile file exe này thành một thư mục chứa code chạy app này.

![decompiler](buyandbuy_3.png)
![decompiling_result](buyandbuy_4.png)

Trong thư mục `pyc/game10.exe_extracted` có chứa các file `.pyc` khác, nhưng chúng ta chỉ tập trung chú ý vào file `game10.pyc`, vì đây là file chứa logic của app. Mở ra thì chúng ta thấy có file `game10.py` chứa đoạn code chạy logic trên.

![game10.pyc](buyandbuy_5.png)

```py title="game10.py" {6-9, 36-41, 47-49}
import random
import time

class MemoryGame:
    def __init__(self):
        self.secret_flag = 'CTB{memory_analysis_is_key}'
        self.score = 0
        self.level = 1
        self.high_score = 0

    def print_welcome(self):
        print('==================================================')
        print('Chào mừng đến với Memory Game! ')
        print('Nhiệm vụ: Tăng điểm của bạn để mở khóa phần thưởng!')
        print('==================================================')
        time.sleep(10)

    def update_high_score(self):
        if self.score > self.high_score:
            self.high_score = self.score

    def show_instructions(self):
        print('\n================ HƯỚNG DẪN =================')
        print('1. Chọn hành động (1) để tăng điểm.')
        print('2. Khi điểm đủ cao, bạn sẽ nhận được flag bí mật.')
        print('3. Thoát game bằng cách chọn (2).')
        print('==================================================')
        time.sleep(1)

    def play(self):
        self.print_welcome()
        self.show_instructions()
        while self.score < 100:
            print(f'\n[Level {self.level}] Điểm hiện tại: {self.score} | High Score: {self.high_score}')
            action = input('Chọn hành động (1) Tăng điểm, (2) Thoát: ')
            if action == '1':
                earned_points = random.randint(5, 15)
                self.score += earned_points
                print(f' Bạn vừa kiếm được {earned_points} điểm!')
                self.level += 1
                self.update_high_score()
            elif action == '2':
                print('Cảm ơn bạn đã chơi!')
                break
            print('Lựa chọn không hợp lệ. Vui lòng chọn lại.')
            time.sleep(1)
        if self.score >= 100:
            print(' Chúc mừng! Bạn đã mở khóa phần thưởng bí mật!')
            print(f' FLAG: {self.secret_flag}')
            time.sleep(100)
            return
        print('Chưa đủ điểm để mở khóa phần thưởng. Hãy thử lại sau!')

game = MemoryGame()
game.play()
```

Game này chỉ đơn giản với 1 hành động duy nhất: người chơi sẽ nhập `1`, điểm người chơi nhận được sẽ là random trong khoảng `[5, 15]` và cộng thẳng vào `score`; chỉ khi `score >= 100` thì người chơi sẽ nhận được flag. Và đó chính là cách mà chúng ta đã thử ở phía trên.

**Flag: :spoiler[CTB{memory_analysis_is_key}]**

# (MISC) Base32 - 50 points

> `INHUIRK7KRHUCTS7IJKUO63CMFZWKMZSL5YGCZDENFXGOX3GOVXH2===`

Ở bài này, và một số bài tương tự ở phía sau này, đa số mình sẽ dùng tool [kt.gy](https://kt.gy/tools.html#conv/) để có thể giải, bởi đa số các dạng encode/decode đều nằm ở đây. Ngoài ra, việc sử dụng các tool khác là tùy mỗi người.

![kt.gy](ktgy.png)

**Flag: :spoiler[CODE_TOAN_BUG{base32_padding_fun}]**

# (MISC) Nhị phân - 50 points

> `01000011 01001111 01000100 01000101 01011111 01010100 01001111 01000001 01001110 01011111 01000010 01010101 01000111 01111011 01101111 01101110 01100101 01110011 01011111 01100001 01101110 01100100 01011111 01111010 01100101 01110010 01101111 01110011 01111101`

**Flag: :spoiler[CODE_TOAN_BUG{ones_and_zeros}]**

# (MISC) Base85 - 75 points

> `6Vg*=?W9fe:1$=f7seZc@qfX:2.('=?Y!_cF(Kb`

Ngoài tool phía trên, thì cũng có những kiểu encode/decode phức tạp hơn. Ở đây mình hay dùng những tool ở [cryptii](https://cryptii.com/pipes) hay [dcode.fr](https://www.dcode.fr) để có thể giải những bài như này.

Đọc thêm về [Base85/Ascii85](https://en.wikipedia.org/wiki/Ascii85). Hint: :spoiler[dcode.fr/ascii-85-encoding]

**Flag: :spoiler[CODE_TOAN_BUG{ascii85_is_dense}]**

# (MISC) ROT47 - 75 points

> `r~st0%~p}0q&vLC@Ecf04@G6CD0DJ>3@=DN`

Đọc thêm về [ROT47](https://en.wikipedia.org/wiki/ROT13#Variants_and_combinations). Hint: :spoiler[dcode.fr/rot-47-cipher]

**Flag: :spoiler[CODE_TOAN_BUG{rot47_covers_symbols}]**

# (MISC) Base58 - 75 points

> `5XkRLZKCXg5zWPQyBUXHCXgvDYEFmfCYzzoL725E8R32`

Đọc thêm về [Base58](https://en.wikipedia.org/wiki/Binary-to-text_encoding#Base58). Hint: :spoiler[dcode.fr/base-58-cipher]

**Flag: :spoiler[CODE_TOAN_BUG{bitcoin_uses_this}]**

# (MISC) UUEncode - 75 points

> `B0T]$15]43T%.7T)51WMO;&1?<V-H;V]L7W5U96YC;V1E?0`

Đọc thêm về [UUEncoding](https://en.wikipedia.org/wiki/Uuencoding). Hint: :spoiler[dcode.fr/uu-encoding]

**Flag: :spoiler[CODE_TOAN_BUG{old_school_uuencode}]**

# (MISC) Não phẳng - 100 points

> `+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++.++++++++++++.-----------.+.++++++++++++++++++++++++++.-----------.-----.--------------.+++++++++++++.+++++++++++++++++.-----------------------------.+++++++++++++++++++.--------------.++++++++++++++++++++++++++++++++++++++++++++++++++++.-------------------------.++++.+++++++++++++++++++++++.`

Đây là một dạng code của [Brainfuck](https://en.wikipedia.org/wiki/Brainfuck). Chúng ta không nhất thiết phải hiểu nó là gì, chỉ biết nó là một programming language và cần một compiler để chạy code đó. Có rất nhiều compiler trên mạng để bạn có thể chạy, và nó sẽ trả ra kết quả là flag mà bạn đang cần.

![brainfuck](brainfuck.png)

**Flag: :spoiler[CODE_TOAN_BUG{bf}]**

# (MISC) Búp bê Nga - 100 points

> Giải nén tới tận cùng để lấy `flag.txt`.

Thật ra bài này chỉ nói bạn phải giải nén đến tận cuối cùng của các file zip thì mới thấy được flag. Thế nhưng, nếu bạn xài các app về đọc và xử lý file nén (như WinRAR, 7-Zip, ...) hay đang dùng Windows 11, thì việc xem flag còn dễ hơn: chỉ cần click vào file zip là có thể biết được bên trong file tiếp theo có thông tin gì. 

![zip](zip.png)

**Flag: :spoiler[CODE_TOAN_BUG{zip_in_zip_in_zip}]**

# (MISC) Chuỗi DNA - 100 points

> `A = 00, C = 01, G = 10, T = 11`

`CAATCATTCACACACCCCTTCCCACATTCAACCATGCCTTCAAGCCCCCACTCTGTCGCTCGCCCGTGCGCCCTCACGGCCGATCCTTCGATCGTTCGCACGCCCTTC`

Đầu tiên, theo như đề bài, chúng ta cần đổi chuỗi này về dãy 0/1 trước. Biết được đây là mã nhị phân, chúng ta sẽ đổi mã nhị phân này thành mã ASCII.

```py title="script.py"
code = "CAATCATTCACACACCCCTTCCCACATTCAACCATGCCTTCAAGCCCCCACTCTGTCGCTCGCCCGTGCGCCCTCACGGCCGATCCTTCGATCGTTCGCACGCCCTTC"
result = code.replace("A", "00").replace("C", "01").replace("G", "10").replace("T", "11")
print(result)
```

`010000110100111101000100010001010101111101010100010011110100000101001110010111110100001001010101010001110111101101100111011001010110111001100101011101000110100101100011010111110110001101101111011001000110010101111101`

![dna](dna.png)

**Flag: :spoiler[CODE_TOAN_BUG{genetic_code}]**

# (MISC) Bacon ẩn - 100 points

> `AAAAB AAAAA AAABA ABBBA ABBAB`

Đọc thêm về [Bacon's cipher](https://en.wikipedia.org/wiki/Bacon%27s_cipher). Hint: :spoiler[cryptii.com/pipes/bacon-cipher/]

**Flag: :spoiler[CODE_TOAN_BUG{BACON}]**

# (MISC) Gõ tường - 100 points

> Tap code (Polybius 5x5, K tính như C). Mỗi chữ = (hàng) (cột) tiếng gõ.
> `....  .... / .  . / ...  .....`

Đọc thêm về [Polybius square](https://en.wikipedia.org/wiki/Polybius_square).

**Flag: :spoiler[CODE_TOAN_BUG{TAP}]**

# (MISC) Đọc đúng vị trí - 100 points

> 4 byte đầu file (little-endian uint32) là offset (tính từ đầu file) nơi flag bắt đầu.

Đọc đề bài cũng có thể hình dung ra thứ tự cần giải của bài này như thế nào:
- Đọc file `blob.bin` để làm `text`
- Lấy 4 byte đầu làm `uint32 little-endian`, unpack nó để làm `offset`
- Đọc lại từ `text` của file và lấy từ đoạn `offset` trở đi

```py title='script.py'
import struct
with open("blob.bin", "rb") as f: text = f.read()
offset = struct.unpack("<I", text[:4])[0]
flag = text[offset:]
print(flag.decode("ascii", errors="ignore"))
```

```shell
$ python script.py
CODE_TOAN_BUG{read_at_the_offset}SSM[␦|nIywCU;{O~G:AAtu9ogodaC)[x)skX"Qx-E      KS_a3␦v18g=hX:];\sQ%bKLLP}g
<&;3ns_B/F`NyG{5:27U*ul
```

**Flag: :spoiler[CODE_TOAN_BUG{read_at_the_offset}]**

# (WEB) Xem mã nguồn - 50 points

```html title='index.html' {3}
<!doctype html><html><head><title>Trang mẫu</title></head>
<body><h1>Chào mừng</h1><p>Không có gì ở đây.</p>
<!-- TODO: xoá dòng này trước khi deploy: CODE_TOAN_BUG{view_source_luke} -->
</body></html>
```

**Flag: :spoiler[CODE_TOAN_BUG{view_source_luke}]**

# (WEB) Bánh quy - 75 points

```txt title='response.txt'
Set-Cookie: session=eyJyb2xlIjogImd1ZXN0IiwgImZsYWciOiAiQ09ERV9UT0FOX0JVR3tjb29raWVzX2FyZV9iYXNlNjR9In0=; Path=/; HttpOnly
```

![cookie](cookie.png)

**Flag: :spoiler[CODE_TOAN_BUG{cookies_are_base64}]**

# (WEB) JWT yếu - 100 points

> `eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJ1c2VyIjogImd1ZXN0IiwgImZsYWciOiAiQ09ERV9UT0FOX0JVR3t3ZWFrX2p3dF9zZWNyZXR9In0.ZlXKn4ZppouJzy8fzmDsdSSWAO4hKldP3LrQRdrcpzw`

Đây là JSON Web Token, và có một tool để có thể decode các header, payload cũng như signature của token trên, là [JWT.io](https://www.jwt.io).

![jwt_1](jwt_1.png)

**Flag: :spoiler[CODE_TOAN_BUG{weak_jwt_secret}]**

# (WEB) JWT alg=none - 100 points

> `eyJhbGciOiAibm9uZSIsICJ0eXAiOiAiSldUIn0.eyJhZG1pbiI6IGZhbHNlLCAiZmxhZyI6ICJDT0RFX1RPQU5fQlVHe2FsZ19ub25lX2lzX2Rhbmdlcm91c30ifQ.`

![jwt_2](jwt_2.png)

**Flag: :spoiler[CODE_TOAN_BUG{alg_none_is_dangerous}]**