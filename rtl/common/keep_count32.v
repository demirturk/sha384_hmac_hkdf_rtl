`timescale 1ns/1ps

module keep_count32 (
    input  wire [3:0] keep,
    output reg  [2:0] count,
    output reg        valid_mask
);
    always @(*) begin
        count      = 3'd0;
        valid_mask = 1'b0;
        case (keep)
            4'b0000: begin count = 3'd0; valid_mask = 1'b1; end
            4'b0001: begin count = 3'd1; valid_mask = 1'b1; end
            4'b0011: begin count = 3'd2; valid_mask = 1'b1; end
            4'b0111: begin count = 3'd3; valid_mask = 1'b1; end
            4'b1111: begin count = 3'd4; valid_mask = 1'b1; end
            default: begin count = 3'd0; valid_mask = 1'b0; end
        endcase
    end
endmodule
