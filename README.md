# ONNIGHTT — website full-stack

## Có gì trong bộ mã nguồn
- Website responsive, trang tài khoản, VOTE / rạp chiếu (nội dung mẫu).
- Đăng ký, đăng nhập, mật khẩu băm bằng `scrypt`, session lưu SQLite.
- Liên kết ngân hàng; số tài khoản được mã hóa AES-256-GCM và chỉ hiển thị 4 số cuối.
- Tạo yêu cầu nạp tiền; admin duyệt sau khi xác minh khoản tiền đã nhận.
- Rút tiền giữ số dư ngay khi gửi yêu cầu; từ chối sẽ hoàn lại số dư.
- Trang `/admin.html`: thống kê, duyệt/từ chối, đánh dấu đã chuyển, khóa/mở tài khoản, nhật ký.
- CSRF token, rate limit đăng nhập/đăng ký, Helmet security headers.

## Chạy thử trên máy tính
1. Cài Node.js 20 trở lên.
2. Sao chép `.env.example` thành `.env`.
3. Tạo hai khóa bí mật:
   - `SESSION_SECRET`: chuỗi ngẫu nhiên dài tối thiểu 32 ký tự.
   - `BANK_ENCRYPTION_KEY`: đúng 64 ký tự hex (32 bytes). Có thể tạo bằng `openssl rand -hex 32`.
4. Đổi `ADMIN_EMAIL`, `ADMIN_PASSWORD` thành thông tin riêng, mật khẩu mạnh.
5. Chạy `npm install`, sau đó `npm start`.
6. Mở `http://localhost:3000`, trang quản trị ở `http://localhost:3000/admin.html`.

## Triển khai Render
- Tạo Web Service từ repository GitHub chứa toàn bộ thư mục này.
- Build Command: `npm install`
- Start Command: `npm start`
- Runtime: Node.
- Thêm đủ biến môi trường từ `.env.example`; đặt `NODE_ENV=production`, `APP_ORIGIN` thành URL website.
- Gắn Persistent Disk và đặt `DB_PATH=/var/data/onnightt.sqlite` (Mount Path `/var/data`). Cần đảm bảo thư mục dữ liệu tồn tại/quyền ghi.
- Database ứng dụng và session store cùng nằm trong thư mục `DB_PATH` để tồn tại qua lần khởi động lại.
- Không đưa `.env` lên GitHub. Sao lưu database định kỳ. HTTPS bắt buộc ở production.

## Giới hạn quan trọng
Đây là nền tảng quản lý yêu cầu và số dư nội bộ, không phải cổng thanh toán. Không tự động nhận diện tiền chuyển khoản hoặc chuyển tiền ngân hàng. Admin chỉ duyệt nạp sau khi xác minh khoản tiền đã vào tài khoản của đơn vị vận hành; khi rút, cần chuyển tiền qua kênh ngân hàng hợp pháp bên ngoài rồi mới đánh dấu đã chuyển. Muốn thanh toán thật cần tích hợp nhà cung cấp được cấp phép, webhook có chữ ký, đối soát, quy trình KYC/AML và kiểm thử bảo mật/pháp lý phù hợp.
Không thể cam kết “không có lỗi” trên mọi thiết bị/môi trường; hãy staging và kiểm thử trước khi dùng thật.
