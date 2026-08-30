`timescale 1ns/1ps

module sha384_matched_tiny_core (
    input              clk,
    input              rst_n,

    input              start,
    input              init,
    input              finish,

    input      [7:0]   in_data,
    input              in_valid,
    output             in_ready,
    input              in_last,

    output reg [383:0] digest,
    output reg [7:0]   digest_bytes,
    output reg         digest_valid,

    output             busy,
    output             done,
    output             error
);

    reg [1023:0] block_reg;
    reg [1023:0] pad_block1_reg;

    reg [7:0]   block_byte_count_reg;
    reg [63:0]  msg_len_bits_reg;

    reg         final_block_pending_reg;
    reg         second_pad_pending_reg;

    reg [6:0]   round_ctr_reg;

    reg [63:0]  h0_reg;
    reg [63:0]  h1_reg;
    reg [63:0]  h2_reg;
    reg [63:0]  h3_reg;
    reg [63:0]  h4_reg;
    reg [63:0]  h5_reg;
    reg [63:0]  h6_reg;
    reg [63:0]  h7_reg;

    reg [63:0]  a_reg;
    reg [63:0]  b_reg;
    reg [63:0]  c_reg;
    reg [63:0]  d_reg;
    reg [63:0]  e_reg;
    reg [63:0]  f_reg;
    reg [63:0]  g_reg;
    reg [63:0]  h_reg;

    reg [63:0]  w_cur_reg;
    reg [63:0]  k_cur_reg;

    reg [63:0]  w_mem_reg [0:15];

    integer i;

    wire        ctrl_in_ready_w;
    wire        ctrl_core_init_w;
    wire        ctrl_pad_prep_en_w;
    wire        ctrl_compress_init_en_w;
    wire        ctrl_round_fire_w;
    wire        ctrl_state_acc_en_w;
    wire        ctrl_load_second_pad_block_w;
    wire        ctrl_digest_commit_w;
    wire        ctrl_busy_w;
    wire        ctrl_done_w;
    wire        ctrl_error_w;
    wire [3:0]  ctrl_state_dbg_w;

    wire accept_fire_w;
    wire accept_last_w;
    wire block_full_w;
    wire round_is_last_w;
    wire finish_req_w;

    wire [1023:0] pad_block0_w;
    wire [1023:0] pad_block1_w;
    wire         pad_block0_valid_w;
    wire         pad_block1_valid_w;
    wire         pad_two_block_w;
    wire         pad_error_w;

    wire [3:0] ring_idx_w;
    wire [6:0] round_ctr_next_w;
    wire [3:0] ring_idx_next_w;

    wire [63:0] sched_next_tm16_w;
    wire [63:0] sched_next_tm15_w;
    wire [63:0] sched_next_tm7_w;
    wire [63:0] sched_next_tm2_w;
    wire [63:0] sched_next_sigma0_w;
    wire [63:0] sched_next_sigma1_w;
    wire [63:0] sched_next_word_w;

    wire [63:0] next_w_cur_w;
    wire [63:0] next_k_cur_w;

    wire [63:0] round_a_w;
    wire [63:0] round_b_w;
    wire [63:0] round_c_w;
    wire [63:0] round_d_w;
    wire [63:0] round_e_w;
    wire [63:0] round_f_w;
    wire [63:0] round_g_w;
    wire [63:0] round_h_w;
    wire [63:0] round_temp1_w;
    wire [63:0] round_temp2_w;

    wire [63:0] h0_acc_w;
    wire [63:0] h1_acc_w;
    wire [63:0] h2_acc_w;
    wire [63:0] h3_acc_w;
    wire [63:0] h4_acc_w;
    wire [63:0] h5_acc_w;
    wire [63:0] h6_acc_w;
    wire [63:0] h7_acc_w;



    function [63:0] sha384_k_const;
        input [6:0] n;
        begin case(n)
        0:sha384_k_const=64'h428a2f98d728ae22;1:sha384_k_const=64'h7137449123ef65cd;2:sha384_k_const=64'hb5c0fbcfec4d3b2f;3:sha384_k_const=64'he9b5dba58189dbbc;
        4:sha384_k_const=64'h3956c25bf348b538;5:sha384_k_const=64'h59f111f1b605d019;6:sha384_k_const=64'h923f82a4af194f9b;7:sha384_k_const=64'hab1c5ed5da6d8118;
        8:sha384_k_const=64'hd807aa98a3030242;9:sha384_k_const=64'h12835b0145706fbe;10:sha384_k_const=64'h243185be4ee4b28c;11:sha384_k_const=64'h550c7dc3d5ffb4e2;
        12:sha384_k_const=64'h72be5d74f27b896f;13:sha384_k_const=64'h80deb1fe3b1696b1;14:sha384_k_const=64'h9bdc06a725c71235;15:sha384_k_const=64'hc19bf174cf692694;
        16:sha384_k_const=64'he49b69c19ef14ad2;17:sha384_k_const=64'hefbe4786384f25e3;18:sha384_k_const=64'h0fc19dc68b8cd5b5;19:sha384_k_const=64'h240ca1cc77ac9c65;
        20:sha384_k_const=64'h2de92c6f592b0275;21:sha384_k_const=64'h4a7484aa6ea6e483;22:sha384_k_const=64'h5cb0a9dcbd41fbd4;23:sha384_k_const=64'h76f988da831153b5;
        24:sha384_k_const=64'h983e5152ee66dfab;25:sha384_k_const=64'ha831c66d2db43210;26:sha384_k_const=64'hb00327c898fb213f;27:sha384_k_const=64'hbf597fc7beef0ee4;
        28:sha384_k_const=64'hc6e00bf33da88fc2;29:sha384_k_const=64'hd5a79147930aa725;30:sha384_k_const=64'h06ca6351e003826f;31:sha384_k_const=64'h142929670a0e6e70;
        32:sha384_k_const=64'h27b70a8546d22ffc;33:sha384_k_const=64'h2e1b21385c26c926;34:sha384_k_const=64'h4d2c6dfc5ac42aed;35:sha384_k_const=64'h53380d139d95b3df;
        36:sha384_k_const=64'h650a73548baf63de;37:sha384_k_const=64'h766a0abb3c77b2a8;38:sha384_k_const=64'h81c2c92e47edaee6;39:sha384_k_const=64'h92722c851482353b;
        40:sha384_k_const=64'ha2bfe8a14cf10364;41:sha384_k_const=64'ha81a664bbc423001;42:sha384_k_const=64'hc24b8b70d0f89791;43:sha384_k_const=64'hc76c51a30654be30;
        44:sha384_k_const=64'hd192e819d6ef5218;45:sha384_k_const=64'hd69906245565a910;46:sha384_k_const=64'hf40e35855771202a;47:sha384_k_const=64'h106aa07032bbd1b8;
        48:sha384_k_const=64'h19a4c116b8d2d0c8;49:sha384_k_const=64'h1e376c085141ab53;50:sha384_k_const=64'h2748774cdf8eeb99;51:sha384_k_const=64'h34b0bcb5e19b48a8;
        52:sha384_k_const=64'h391c0cb3c5c95a63;53:sha384_k_const=64'h4ed8aa4ae3418acb;54:sha384_k_const=64'h5b9cca4f7763e373;55:sha384_k_const=64'h682e6ff3d6b2b8a3;
        56:sha384_k_const=64'h748f82ee5defb2fc;57:sha384_k_const=64'h78a5636f43172f60;58:sha384_k_const=64'h84c87814a1f0ab72;59:sha384_k_const=64'h8cc702081a6439ec;
        60:sha384_k_const=64'h90befffa23631e28;61:sha384_k_const=64'ha4506cebde82bde9;62:sha384_k_const=64'hbef9a3f7b2c67915;63:sha384_k_const=64'hc67178f2e372532b;
        64:sha384_k_const=64'hca273eceea26619c;65:sha384_k_const=64'hd186b8c721c0c207;66:sha384_k_const=64'heada7dd6cde0eb1e;67:sha384_k_const=64'hf57d4f7fee6ed178;
        68:sha384_k_const=64'h06f067aa72176fba;69:sha384_k_const=64'h0a637dc5a2c898a6;70:sha384_k_const=64'h113f9804bef90dae;71:sha384_k_const=64'h1b710b35131c471b;
        72:sha384_k_const=64'h28db77f523047d84;73:sha384_k_const=64'h32caab7b40c72493;74:sha384_k_const=64'h3c9ebe0a15c9bebc;75:sha384_k_const=64'h431d67c49c100d4c;
        76:sha384_k_const=64'h4cc5d4becb3e42b6;77:sha384_k_const=64'h597f299cfc657e2a;78:sha384_k_const=64'h5fcb6fab3ad6faec;default:sha384_k_const=64'h6c44198c4a475817;
        endcase end
    endfunction

    function [63:0] ring_read_after_write;
        input [3:0] idx;
        begin
            if ((round_ctr_reg >= 7'd16) && (idx == ring_idx_w)) begin
                ring_read_after_write = w_cur_reg;
            end
            else begin
                ring_read_after_write = w_mem_reg[idx];
            end
        end
    endfunction

    assign in_ready = ctrl_in_ready_w;
    assign busy     = ctrl_busy_w;
    assign done     = ctrl_done_w;
    assign error    = ctrl_error_w;

    assign accept_fire_w   = in_valid && ctrl_in_ready_w;
    assign accept_last_w   = accept_fire_w && in_last;
    assign block_full_w    = accept_fire_w && (block_byte_count_reg == 8'd127);
    assign round_is_last_w = (round_ctr_reg == 7'd79);
    assign finish_req_w    = finish && ctrl_in_ready_w && !accept_fire_w && !final_block_pending_reg;

    assign ring_idx_w      = round_ctr_reg[3:0];
    assign round_ctr_next_w = round_ctr_reg + 7'd1;
    assign ring_idx_next_w  = round_ctr_next_w[3:0];

    assign sched_next_tm16_w = ring_read_after_write(ring_idx_next_w);
    assign sched_next_tm15_w = ring_read_after_write(ring_idx_next_w + 4'd1);
    assign sched_next_tm7_w  = ring_read_after_write(ring_idx_next_w + 4'd9);
    assign sched_next_tm2_w  = ring_read_after_write(ring_idx_next_w + 4'd14);

    assign next_w_cur_w = (round_ctr_next_w < 7'd16) ? w_mem_reg[ring_idx_next_w] : sched_next_word_w;
    assign next_k_cur_w = sha384_k_const(round_ctr_next_w);

    sha384_matched_ctrl u_sha384_matched_tiny_ctrl (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .start                 (start),
        .init                  (init),
        .accept_fire           (accept_fire_w),
        .accept_last           (accept_last_w),
        .block_full            (block_full_w),
        .pad_error             (pad_error_w),
        .final_block_pending   (final_block_pending_reg),
        .need_second_pad_block (second_pad_pending_reg),
        .round_is_last         (round_is_last_w),
        .finish_req            (finish_req_w),
        .in_ready              (ctrl_in_ready_w),
        .core_init             (ctrl_core_init_w),
        .pad_prep_en           (ctrl_pad_prep_en_w),
        .compress_init_en      (ctrl_compress_init_en_w),
        .round_fire            (ctrl_round_fire_w),
        .state_acc_en          (ctrl_state_acc_en_w),
        .load_second_pad_block (ctrl_load_second_pad_block_w),
        .digest_commit         (ctrl_digest_commit_w),
        .busy                  (ctrl_busy_w),
        .done                  (ctrl_done_w),
        .error                 (ctrl_error_w),
        .state_dbg             (ctrl_state_dbg_w)
    );

    sha384_matched_tiny_padder u_sha384_matched_tiny_padder (
        .block_in         (block_reg),
        .block_byte_count (block_byte_count_reg),
        .msg_len_bits     (msg_len_bits_reg),
        .block0_out       (pad_block0_w),
        .block1_out       (pad_block1_w),
        .block0_valid     (pad_block0_valid_w),
        .block1_valid     (pad_block1_valid_w),
        .two_block        (pad_two_block_w),
        .error            (pad_error_w)
    );

    sha384_matched_tiny_sched1 u_sha384_matched_tiny_sched1_next (
        .w_tm16      (sched_next_tm16_w),
        .w_tm15      (sched_next_tm15_w),
        .w_tm7       (sched_next_tm7_w),
        .w_tm2       (sched_next_tm2_w),
        .sigma0_out  (sched_next_sigma0_w),
        .sigma1_out  (sched_next_sigma1_w),
        .w_new_out   (sched_next_word_w)
    );

    sha384_matched_tiny_round1 u_sha384_matched_tiny_round1 (
        .a_in        (a_reg),
        .b_in        (b_reg),
        .c_in        (c_reg),
        .d_in        (d_reg),
        .e_in        (e_reg),
        .f_in        (f_reg),
        .g_in        (g_reg),
        .h_in        (h_reg),
        .w_in        (w_cur_reg),
        .k_in        (k_cur_reg),
        .a_out       (round_a_w),
        .b_out       (round_b_w),
        .c_out       (round_c_w),
        .d_out       (round_d_w),
        .e_out       (round_e_w),
        .f_out       (round_f_w),
        .g_out       (round_g_w),
        .h_out       (round_h_w),
        .temp1_out   (round_temp1_w),
        .temp2_out   (round_temp2_w)
    );

    sha384_matched_tiny_state u_sha384_matched_tiny_state (
        .h0_in       (h0_reg), .h1_in(h1_reg), .h2_in(h2_reg), .h3_in(h3_reg),
        .h4_in       (h4_reg), .h5_in(h5_reg), .h6_in(h6_reg), .h7_in(h7_reg),
        .a_in        (a_reg),  .b_in(b_reg),  .c_in(c_reg),  .d_in(d_reg),
        .e_in        (e_reg),  .f_in(f_reg),  .g_in(g_reg),  .h_in(h_reg),
        .h0_out      (h0_acc_w), .h1_out(h1_acc_w), .h2_out(h2_acc_w), .h3_out(h3_acc_w),
        .h4_out      (h4_acc_w), .h5_out(h5_acc_w), .h6_out(h6_acc_w), .h7_out(h7_acc_w)
    );

    always @(posedge clk) begin
        if (!rst_n) begin
            block_reg               <= 1024'd0;
            pad_block1_reg          <= 1024'd0;
            block_byte_count_reg    <= 7'd0;
            msg_len_bits_reg        <= 64'd0;
            final_block_pending_reg <= 1'b0;
            second_pad_pending_reg  <= 1'b0;
            round_ctr_reg           <= 7'd0;
            h0_reg <= 64'd0; h1_reg <= 64'd0; h2_reg <= 64'd0; h3_reg <= 64'd0;
            h4_reg <= 64'd0; h5_reg <= 64'd0; h6_reg <= 64'd0; h7_reg <= 64'd0;
            a_reg <= 64'd0; b_reg <= 64'd0; c_reg <= 64'd0; d_reg <= 64'd0;
            e_reg <= 64'd0; f_reg <= 64'd0; g_reg <= 64'd0; h_reg <= 64'd0;
            w_cur_reg <= 64'd0; k_cur_reg <= 64'd0;
            digest       <= 384'd0;
            digest_bytes <= 8'd0;
            digest_valid <= 1'b0;
            for (i = 0; i < 16; i = i + 1) begin
                w_mem_reg[i] <= 64'd0;
            end
        end
        else begin
            if (ctrl_core_init_w) begin
                block_reg               <= 1024'd0;
                pad_block1_reg          <= 1024'd0;
                block_byte_count_reg    <= 7'd0;
                msg_len_bits_reg        <= 64'd0;
                final_block_pending_reg <= 1'b0;
                second_pad_pending_reg  <= 1'b0;
                round_ctr_reg           <= 7'd0;
                h0_reg <= 64'hcbbb9d5dc1059ed8; h1_reg <= 64'h629a292a367cd507;
                h2_reg <= 64'h9159015a3070dd17; h3_reg <= 64'h152fecd8f70e5939;
                h4_reg <= 64'h67332667ffc00b31; h5_reg <= 64'h8eb44a8768581511;
                h6_reg <= 64'hdb0c2e0d64f98fa7; h7_reg <= 64'h47b5481dbefa4fa4;
                a_reg <= 64'd0; b_reg <= 64'd0; c_reg <= 64'd0; d_reg <= 64'd0;
                e_reg <= 64'd0; f_reg <= 64'd0; g_reg <= 64'd0; h_reg <= 64'd0;
                w_cur_reg <= 64'd0; k_cur_reg <= 64'd0;
                digest       <= 384'd0;
                digest_bytes <= 8'd0;
                digest_valid <= 1'b0;
                for (i = 0; i < 16; i = i + 1) begin
                    w_mem_reg[i] <= 64'd0;
                end
            end
            else begin
                if (finish_req_w) begin
                    final_block_pending_reg <= 1'b1;
                end
                if (accept_fire_w) begin
                    block_reg <= (block_reg << 8) | {1016'd0, in_data};
                    if (block_byte_count_reg != 8'd128) begin
                        block_byte_count_reg <= block_byte_count_reg + 8'd1;
                    end
                    msg_len_bits_reg <= msg_len_bits_reg + 64'd8;
                    if (accept_last_w) begin
                        final_block_pending_reg <= 1'b1;
                    end
                end
                if (ctrl_pad_prep_en_w) begin
                    block_reg              <= pad_block0_w;
                    pad_block1_reg         <= pad_block1_w;
                    second_pad_pending_reg <= pad_block1_valid_w;
                    block_byte_count_reg   <= 7'd0;
                end
                if (ctrl_load_second_pad_block_w) begin
                    block_reg              <= pad_block1_reg;
                    second_pad_pending_reg <= 1'b0;
                    block_byte_count_reg   <= 7'd0;
                end
                if (ctrl_compress_init_en_w) begin
                    round_ctr_reg <= 7'd0;
                    a_reg <= h0_reg; b_reg <= h1_reg; c_reg <= h2_reg; d_reg <= h3_reg;
                    e_reg <= h4_reg; f_reg <= h5_reg; g_reg <= h6_reg; h_reg <= h7_reg;
                    w_mem_reg[0]  <= block_reg[1023:960];
                    w_mem_reg[1]  <= block_reg[959:896];
                    w_mem_reg[2]  <= block_reg[895:832];
                    w_mem_reg[3]  <= block_reg[831:768];
                    w_mem_reg[4]  <= block_reg[767:704];
                    w_mem_reg[5]  <= block_reg[703:640];
                    w_mem_reg[6]  <= block_reg[639:576];
                    w_mem_reg[7]  <= block_reg[575:512];
                    w_mem_reg[8]  <= block_reg[511:448];
                    w_mem_reg[9]  <= block_reg[447:384];
                    w_mem_reg[10] <= block_reg[383:320];
                    w_mem_reg[11] <= block_reg[319:256];
                    w_mem_reg[12] <= block_reg[255:192];
                    w_mem_reg[13] <= block_reg[191:128];
                    w_mem_reg[14] <= block_reg[127:64];
                    w_mem_reg[15] <= block_reg[63:0];
                    w_cur_reg <= block_reg[1023:960];
                    k_cur_reg <= sha384_k_const(7'd0);
                end
                if (ctrl_round_fire_w) begin
                    if (round_ctr_reg >= 7'd16) begin
                        w_mem_reg[ring_idx_w] <= w_cur_reg;
                    end
                    a_reg <= round_a_w; b_reg <= round_b_w; c_reg <= round_c_w; d_reg <= round_d_w;
                    e_reg <= round_e_w; f_reg <= round_f_w; g_reg <= round_g_w; h_reg <= round_h_w;
                    if (round_ctr_reg != 7'd79) begin
                        round_ctr_reg <= round_ctr_next_w;
                        w_cur_reg     <= next_w_cur_w;
                        k_cur_reg     <= next_k_cur_w;
                    end
                end
                if (ctrl_state_acc_en_w) begin
                    h0_reg <= h0_acc_w; h1_reg <= h1_acc_w; h2_reg <= h2_acc_w; h3_reg <= h3_acc_w;
                    h4_reg <= h4_acc_w; h5_reg <= h5_acc_w; h6_reg <= h6_acc_w; h7_reg <= h7_acc_w;
                    if (!final_block_pending_reg) begin
                        block_reg            <= 1024'd0;
                        block_byte_count_reg <= 7'd0;
                    end
                end
                if (ctrl_digest_commit_w) begin
                    digest[383:320] <= h0_reg;
                    digest[319:256] <= h1_reg;
                    digest[255:192] <= h2_reg;
                    digest[191:128] <= h3_reg;
                    digest[127:64]  <= h4_reg;
                    digest[63:0]    <= h5_reg;
                    digest_bytes    <= 8'd48;
                    digest_valid    <= 1'b1;
                    final_block_pending_reg <= 1'b0;
                end
            end
        end
    end

endmodule
