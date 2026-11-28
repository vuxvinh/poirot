# Hook

Hook là hành động được môi trường agent gọi tự động ở các mốc, chẳng hạn trước lúc chạy tool. Thư mục này giữ cấu hình hook Claude Code cho toolkit.

`hooks.json` định nghĩa bước kiểm tra an toàn/phạm vi trước tool call. Tích hợp tệp này theo cấu hình hook của môi trường AI đang dùng. Kiểm tra hook thực sự được bật trước khi dựa vào nó; cài package Python không tự đăng ký hook.
