package com.baguacrypt.app;

/** Bát quái: 8 quẻ làm đáp án cho 10 câu hỏi đề xuất khi hai máy bắt tay. */
final class Bagua {
    static final String[] SYM = {"☰", "☱", "☲", "☳", "☴", "☵", "☶", "☷"};
    static final String[] NAME = {"Càn", "Đoài", "Ly", "Chấn", "Tốn", "Khảm", "Cấn", "Khôn"};
    static final String[] NATURE = {"Trời", "Đầm", "Lửa", "Sấm", "Gió", "Nước", "Núi", "Đất"};
    static final String[] QUESTIONS = {
        "Quẻ nào mở đầu cuộc trò chuyện này?",
        "Hướng gió hôm nay thuộc quẻ nào?",
        "Quẻ nào giữ nhịp cho cuộc trò chuyện?",
        "Ai gác cổng đêm nay? Chọn một quẻ.",
        "Quẻ nào là con đường an toàn nhất?",
        "Quẻ nào đại diện cho điều bí mật cần giữ?",
        "Quẻ nào làm chiếc khóa?",
        "Quẻ nào làm dấu niêm phong?",
        "Quẻ nào bảo vệ lời nói trên đường đi?",
        "Quẻ cuối cùng — chốt hạt giống của hai bạn."
    };
    private Bagua() { }
}
