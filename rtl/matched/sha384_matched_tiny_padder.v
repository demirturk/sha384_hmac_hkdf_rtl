`timescale 1ns/1ps

module sha384_matched_tiny_padder (
    input      [1023:0] block_in,
    input      [7:0]    block_byte_count,
    input      [63:0]   msg_len_bits,
    output reg [1023:0] block0_out,
    output reg [1023:0] block1_out,
    output reg          block0_valid,
    output reg          block1_valid,
    output reg          two_block,
    output reg          error
);
    reg [1023:0] aligned_block_reg;
    reg [1023:0] pad_byte_block_reg;
    reg [1023:0] len_block_reg;
    reg [10:0] shift_bits_reg;

    always @(*) begin
        block0_out=1024'd0; block1_out=1024'd0; block0_valid=1'b0;
        block1_valid=1'b0; two_block=1'b0; error=1'b0;
        aligned_block_reg=1024'd0; pad_byte_block_reg=1024'd0;
        len_block_reg={896'd0,64'd0,msg_len_bits}; shift_bits_reg=11'd0;
        if (block_byte_count <= 8'd111) begin
            if (block_byte_count != 8'd0) begin
                shift_bits_reg=(11'd128-{3'd0,block_byte_count})<<3;
                aligned_block_reg=block_in<<shift_bits_reg;
            end
            pad_byte_block_reg=1024'h80;
            pad_byte_block_reg=pad_byte_block_reg<<((11'd127-{3'd0,block_byte_count})<<3);
            block0_out=aligned_block_reg|pad_byte_block_reg|len_block_reg;
            block0_valid=1'b1;
        end else if (block_byte_count <= 8'd127) begin
            shift_bits_reg=(11'd128-{3'd0,block_byte_count})<<3;
            aligned_block_reg=block_in<<shift_bits_reg;
            pad_byte_block_reg=1024'h80;
            pad_byte_block_reg=pad_byte_block_reg<<((11'd127-{3'd0,block_byte_count})<<3);
            block0_out=aligned_block_reg|pad_byte_block_reg;
            block1_out=len_block_reg; block0_valid=1'b1; block1_valid=1'b1; two_block=1'b1;
        end else if (block_byte_count == 8'd128) begin
            pad_byte_block_reg=1024'h80;
            pad_byte_block_reg=pad_byte_block_reg<<11'd1016;
            block0_out=block_in; block1_out=pad_byte_block_reg|len_block_reg;
            block0_valid=1'b1; block1_valid=1'b1; two_block=1'b1;
        end else error=1'b1;
    end
endmodule
