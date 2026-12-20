# BaguaChat (m98) — nhắn tin nội bộ mã hóa bằng BaguaCrypt

Thêm vào dự án m97, không sửa MainActivity/Crypto:
- `MessengerActivity.java`  giao diện Material 3 (sảnh, 10 câu đề xuất, xác minh, phòng chat). Có biểu tượng khởi chạy riêng "BaguaChat".
- `Handshake.java`          ECDH P-256 + 10 lượt đề xuất (cam kết rồi tiết lộ) + sinh hạt giống + mã xác minh 6 số.
- `ChatSession.java`        mã hóa từng tin bằng Crypto.encryptChunk (99 lớp + AES-256-GCM), khóa riêng mỗi chiều, số thứ tự chống phát lại.
- `Wire.java`, `Bagua.java` khung gói TCP; 8 quẻ + 10 câu hỏi.
- AndroidManifest: thêm quyền INTERNET, ACCESS_NETWORK_STATE và activity MessengerActivity.

Cổng TCP: 48480. Hai máy cùng Wi-Fi hoặc một máy phát điểm truy cập.

Chạy thử giao thức trên JVM (không cần Android):
  javac -d out src/com/baguacrypt/app/{Crypto,Bagua,Wire,Handshake,ChatSession}.java tests/T.java   (T.java cần package com.baguacrypt.app)
  java -cp out com.baguacrypt.app.T
