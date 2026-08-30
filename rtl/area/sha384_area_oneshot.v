`timescale 1ns/1ps

// Reusable area-oriented SHA-384 service.
// Same external contract as the external one-shot interface, but internally follows
// the registered iterative shared-service pattern: synchronous word storage,
// serial block preparation, a timing-partitioned SHA-512 compression round,
// and a 16x64-bit rolling schedule. No byte-wide asynchronous message fanout.
module sha384_area_oneshot #(
    parameter integer MAX_MSG_BYTES = 4096
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         clear,
    input  wire         load_valid,
    output wire         load_ready,
    input  wire [7:0]   load_data,
    input  wire         load_last,
    input  wire [31:0]  msg_len,
    input  wire         start,
    output reg          busy,
    output reg          done,
    output reg          error,
    output reg  [383:0] digest
);
    localparam integer MSG_WORDS = (MAX_MSG_BYTES + 7) / 8;
    localparam [2:0] ST_LOAD  = 3'd0;
    localparam [2:0] ST_FETCH = 3'd1;
    localparam [2:0] ST_PREP  = 3'd2;
    localparam [2:0] ST_ROUND_PREP   = 3'd3;
    localparam [2:0] ST_ROUND_SUM    = 3'd4;
    localparam [2:0] ST_ROUND_COMMIT = 3'd5;
    localparam [2:0] ST_FEED_FORWARD = 3'd6;
    localparam [2:0] ST_DONE         = 3'd7;

    reg [2:0] state_reg;
    (* ram_style = "block" *) reg [63:0] msg_words [0:MSG_WORDS-1];
    reg [31:0] load_count_reg;
    reg        saw_last_reg;
    reg [31:0] msg_len_reg;
    reg [31:0] total_blocks_reg;
    reg [31:0] block_index_reg;
    reg [4:0]  word_index_reg;
    reg [6:0]  round_index_reg;
    reg [63:0] bit_len_reg;
    reg [63:0] source_word_reg;

    reg [63:0] w_mem [0:15];
    reg [63:0] h0_reg,h1_reg,h2_reg,h3_reg,h4_reg,h5_reg,h6_reg,h7_reg;
    reg [63:0] a_reg,b_reg,c_reg,d_reg,e_reg,f_reg,g_reg,hh_reg;
    reg [63:0] round_w_reg,round_t1_left_reg,round_t1_right_reg;
    reg [63:0] round_t1_reg,round_t2_reg;

    integer i;
    integer bj;
    reg [63:0] prep_word_reg;
    reg [31:0] prep_byte_abs_reg;
    reg [31:0] padded_bytes_reg;
    reg [3:0]  length_offset_reg;

    assign load_ready = (state_reg == ST_LOAD) && !busy &&
                        (load_count_reg < MAX_MSG_BYTES);

    function [63:0] rotr64;
        input [63:0] x; input integer n;
        begin rotr64=(x>>n)|(x<<(64-n)); end
    endfunction
    function [63:0] bs0; input [63:0] x; begin bs0=rotr64(x,28)^rotr64(x,34)^rotr64(x,39); end endfunction
    function [63:0] bs1; input [63:0] x; begin bs1=rotr64(x,14)^rotr64(x,18)^rotr64(x,41); end endfunction
    function [63:0] ss0; input [63:0] x; begin ss0=rotr64(x,1)^rotr64(x,8)^(x>>7); end endfunction
    function [63:0] ss1; input [63:0] x; begin ss1=rotr64(x,19)^rotr64(x,61)^(x>>6); end endfunction
    function [63:0] ch;  input [63:0] x,y,z; begin ch=(x&y)^(~x&z); end endfunction
    function [63:0] maj; input [63:0] x,y,z; begin maj=(x&y)^(x&z)^(y&z); end endfunction

    function [63:0] k512;
        input [6:0] n;
        begin case(n)
        0:k512=64'h428a2f98d728ae22;1:k512=64'h7137449123ef65cd;2:k512=64'hb5c0fbcfec4d3b2f;3:k512=64'he9b5dba58189dbbc;
        4:k512=64'h3956c25bf348b538;5:k512=64'h59f111f1b605d019;6:k512=64'h923f82a4af194f9b;7:k512=64'hab1c5ed5da6d8118;
        8:k512=64'hd807aa98a3030242;9:k512=64'h12835b0145706fbe;10:k512=64'h243185be4ee4b28c;11:k512=64'h550c7dc3d5ffb4e2;
        12:k512=64'h72be5d74f27b896f;13:k512=64'h80deb1fe3b1696b1;14:k512=64'h9bdc06a725c71235;15:k512=64'hc19bf174cf692694;
        16:k512=64'he49b69c19ef14ad2;17:k512=64'hefbe4786384f25e3;18:k512=64'h0fc19dc68b8cd5b5;19:k512=64'h240ca1cc77ac9c65;
        20:k512=64'h2de92c6f592b0275;21:k512=64'h4a7484aa6ea6e483;22:k512=64'h5cb0a9dcbd41fbd4;23:k512=64'h76f988da831153b5;
        24:k512=64'h983e5152ee66dfab;25:k512=64'ha831c66d2db43210;26:k512=64'hb00327c898fb213f;27:k512=64'hbf597fc7beef0ee4;
        28:k512=64'hc6e00bf33da88fc2;29:k512=64'hd5a79147930aa725;30:k512=64'h06ca6351e003826f;31:k512=64'h142929670a0e6e70;
        32:k512=64'h27b70a8546d22ffc;33:k512=64'h2e1b21385c26c926;34:k512=64'h4d2c6dfc5ac42aed;35:k512=64'h53380d139d95b3df;
        36:k512=64'h650a73548baf63de;37:k512=64'h766a0abb3c77b2a8;38:k512=64'h81c2c92e47edaee6;39:k512=64'h92722c851482353b;
        40:k512=64'ha2bfe8a14cf10364;41:k512=64'ha81a664bbc423001;42:k512=64'hc24b8b70d0f89791;43:k512=64'hc76c51a30654be30;
        44:k512=64'hd192e819d6ef5218;45:k512=64'hd69906245565a910;46:k512=64'hf40e35855771202a;47:k512=64'h106aa07032bbd1b8;
        48:k512=64'h19a4c116b8d2d0c8;49:k512=64'h1e376c085141ab53;50:k512=64'h2748774cdf8eeb99;51:k512=64'h34b0bcb5e19b48a8;
        52:k512=64'h391c0cb3c5c95a63;53:k512=64'h4ed8aa4ae3418acb;54:k512=64'h5b9cca4f7763e373;55:k512=64'h682e6ff3d6b2b8a3;
        56:k512=64'h748f82ee5defb2fc;57:k512=64'h78a5636f43172f60;58:k512=64'h84c87814a1f0ab72;59:k512=64'h8cc702081a6439ec;
        60:k512=64'h90befffa23631e28;61:k512=64'ha4506cebde82bde9;62:k512=64'hbef9a3f7b2c67915;63:k512=64'hc67178f2e372532b;
        64:k512=64'hca273eceea26619c;65:k512=64'hd186b8c721c0c207;66:k512=64'heada7dd6cde0eb1e;67:k512=64'hf57d4f7fee6ed178;
        68:k512=64'h06f067aa72176fba;69:k512=64'h0a637dc5a2c898a6;70:k512=64'h113f9804bef90dae;71:k512=64'h1b710b35131c471b;
        72:k512=64'h28db77f523047d84;73:k512=64'h32caab7b40c72493;74:k512=64'h3c9ebe0a15c9bebc;75:k512=64'h431d67c49c100d4c;
        76:k512=64'h4cc5d4becb3e42b6;77:k512=64'h597f299cfc657e2a;78:k512=64'h5fcb6fab3ad6faec;default:k512=64'h6c44198c4a475817;
        endcase end
    endfunction

    wire [3:0] im2=(round_index_reg-7'd2)&7'h0f;
    wire [3:0] im7=(round_index_reg-7'd7)&7'h0f;
    wire [3:0] im15=(round_index_reg-7'd15)&7'h0f;
    wire [63:0] wnew_left=ss1(w_mem[im2])+w_mem[im7];
    wire [63:0] wnew_right=ss0(w_mem[im15])+w_mem[round_index_reg[3:0]];
    wire [63:0] wnew=wnew_left+wnew_right;
    wire [63:0] wt=(round_index_reg<16)?w_mem[round_index_reg[3:0]]:wnew;

    // Padding assembly uses only the single RAM word fetched in ST_FETCH.
    always @* begin
        prep_word_reg=64'd0;
        padded_bytes_reg=total_blocks_reg<<7;
        prep_byte_abs_reg=32'd0;
        length_offset_reg=4'd0;
        for(bj=0;bj<8;bj=bj+1) begin
            prep_byte_abs_reg=(block_index_reg<<7)+(word_index_reg<<3)+bj;
            if(prep_byte_abs_reg<msg_len_reg)
                prep_word_reg[63-(bj*8) -:8]=source_word_reg[63-(bj*8) -:8];
            else if(prep_byte_abs_reg==msg_len_reg)
                prep_word_reg[63-(bj*8) -:8]=8'h80;
            else if((prep_byte_abs_reg>=(padded_bytes_reg-8))&&(prep_byte_abs_reg<padded_bytes_reg)) begin
                length_offset_reg=prep_byte_abs_reg-(padded_bytes_reg-8);
                case(length_offset_reg)
                0:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[63:56];
                1:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[55:48];
                2:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[47:40];
                3:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[39:32];
                4:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[31:24];
                5:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[23:16];
                6:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[15:8];
                default:prep_word_reg[63-(bj*8) -:8]=bit_len_reg[7:0];
                endcase
            end
        end
    end

    always @(posedge clk) begin
        if(!rst_n) begin
            state_reg<=ST_LOAD;load_count_reg<=0;saw_last_reg<=0;msg_len_reg<=0;total_blocks_reg<=0;
            block_index_reg<=0;word_index_reg<=0;round_index_reg<=0;bit_len_reg<=0;source_word_reg<=0;
            busy<=0;done<=0;error<=0;digest<=0;
            h0_reg<=0;h1_reg<=0;h2_reg<=0;h3_reg<=0;h4_reg<=0;h5_reg<=0;h6_reg<=0;h7_reg<=0;
            a_reg<=0;b_reg<=0;c_reg<=0;d_reg<=0;e_reg<=0;f_reg<=0;g_reg<=0;hh_reg<=0;
            round_w_reg<=0;round_t1_left_reg<=0;round_t1_right_reg<=0;
            round_t1_reg<=0;round_t2_reg<=0;
            for(i=0;i<16;i=i+1)w_mem[i]<=0;
        end else begin
            done<=0;
            if(clear) begin
                state_reg<=ST_LOAD;load_count_reg<=0;saw_last_reg<=0;busy<=0;error<=0;digest<=0;source_word_reg<=0;
            end else case(state_reg)
            ST_LOAD: begin
                busy<=0;
                if(load_valid&&load_ready) begin
                    case(load_count_reg[2:0])
                    0:msg_words[load_count_reg[31:3]][63:56]<=load_data;
                    1:msg_words[load_count_reg[31:3]][55:48]<=load_data;
                    2:msg_words[load_count_reg[31:3]][47:40]<=load_data;
                    3:msg_words[load_count_reg[31:3]][39:32]<=load_data;
                    4:msg_words[load_count_reg[31:3]][31:24]<=load_data;
                    5:msg_words[load_count_reg[31:3]][23:16]<=load_data;
                    6:msg_words[load_count_reg[31:3]][15:8]<=load_data;
                    default:msg_words[load_count_reg[31:3]][7:0]<=load_data;
                    endcase
                    load_count_reg<=load_count_reg+1;
                    if(load_last)saw_last_reg<=1;
                end
                if(start) begin
                    if((msg_len>MAX_MSG_BYTES)||(load_count_reg!=msg_len)||((msg_len!=0)&&!saw_last_reg)) begin
                        error<=1;state_reg<=ST_DONE;
                    end else begin
                        busy<=1;error<=0;msg_len_reg<=msg_len;bit_len_reg<={29'd0,msg_len,3'b000};
                        total_blocks_reg<=(msg_len+32'd144)>>7;block_index_reg<=0;word_index_reg<=0;
                        h0_reg<=64'hcbbb9d5dc1059ed8;h1_reg<=64'h629a292a367cd507;
                        h2_reg<=64'h9159015a3070dd17;h3_reg<=64'h152fecd8f70e5939;
                        h4_reg<=64'h67332667ffc00b31;h5_reg<=64'h8eb44a8768581511;
                        h6_reg<=64'hdb0c2e0d64f98fa7;h7_reg<=64'h47b5481dbefa4fa4;
                        state_reg<=ST_FETCH;
                    end
                end
            end
            ST_FETCH: begin
                if((((block_index_reg<<4)+word_index_reg)<MSG_WORDS)&&
                   (((((block_index_reg<<4)+word_index_reg)<<3))<msg_len_reg))
                    source_word_reg<=msg_words[(block_index_reg<<4)+word_index_reg];
                else source_word_reg<=64'd0;
                state_reg<=ST_PREP;
            end
            ST_PREP: begin
                w_mem[word_index_reg[3:0]]<=prep_word_reg;
                if(word_index_reg==15) begin
                    a_reg<=h0_reg;b_reg<=h1_reg;c_reg<=h2_reg;d_reg<=h3_reg;
                    e_reg<=h4_reg;f_reg<=h5_reg;g_reg<=h6_reg;hh_reg<=h7_reg;
                    round_index_reg<=0;word_index_reg<=0;state_reg<=ST_ROUND_PREP;
                end else begin
                    word_index_reg<=word_index_reg+1;state_reg<=ST_FETCH;
                end
            end
            ST_ROUND_PREP: begin
                if(round_index_reg>=16)w_mem[round_index_reg[3:0]]<=wnew;
                round_w_reg<=wt;
                round_t1_left_reg<=hh_reg+bs1(e_reg);
                round_t1_right_reg<=ch(e_reg,f_reg,g_reg)+k512(round_index_reg);
                round_t2_reg<=bs0(a_reg)+maj(a_reg,b_reg,c_reg);
                state_reg<=ST_ROUND_SUM;
            end
            ST_ROUND_SUM: begin
                round_t1_reg<=(round_t1_left_reg+round_t1_right_reg)+round_w_reg;
                state_reg<=ST_ROUND_COMMIT;
            end
            ST_ROUND_COMMIT: begin
                a_reg<=round_t1_reg+round_t2_reg;
                b_reg<=a_reg;c_reg<=b_reg;d_reg<=c_reg;
                e_reg<=d_reg+round_t1_reg;
                f_reg<=e_reg;g_reg<=f_reg;hh_reg<=g_reg;
                if(round_index_reg==79) begin
                    state_reg<=ST_FEED_FORWARD;
                end else begin
                    round_index_reg<=round_index_reg+1;
                    state_reg<=ST_ROUND_PREP;
                end
            end
            ST_FEED_FORWARD: begin
                h0_reg<=h0_reg+a_reg;h1_reg<=h1_reg+b_reg;
                h2_reg<=h2_reg+c_reg;h3_reg<=h3_reg+d_reg;
                h4_reg<=h4_reg+e_reg;h5_reg<=h5_reg+f_reg;
                h6_reg<=h6_reg+g_reg;h7_reg<=h7_reg+hh_reg;
                if(block_index_reg+1>=total_blocks_reg) begin
                    digest<={h0_reg+a_reg,h1_reg+b_reg,h2_reg+c_reg,
                             h3_reg+d_reg,h4_reg+e_reg,h5_reg+f_reg};
                    busy<=0;state_reg<=ST_DONE;
                end else begin
                    block_index_reg<=block_index_reg+1;word_index_reg<=0;
                    state_reg<=ST_FETCH;
                end
            end
            ST_DONE: begin
                busy<=0;done<=1;state_reg<=ST_LOAD;load_count_reg<=0;saw_last_reg<=0;
            end
            default: begin error<=1;busy<=0;state_reg<=ST_DONE;end
            endcase
        end
    end
endmodule
