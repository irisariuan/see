import Testing
import Foundation
@testable import SeeJS

@Suite struct JSBeautifierTests {
    @Test func minified() {
        let src = #"function f(a,b){if(a>b){return a-b}else{for(var i=0;i<b;i++)a+=-i;return{x:a,y:[1,2]}}}var s=`t${f(1,2)}`,r=/a\/b/g;switch(s){case 1:g();break;default:h()}"#
        let b = JSBeautifier.beautify(src)
        let expected = """
        function f(a, b) {
          if (a > b) {
            return a - b
          } else {
            for (var i = 0; i < b; i++) a += -i;
            return {
              x: a,
              y: [1, 2]
            }
          }
        }
        var s = `t${f(1, 2)}`, r = /a\\/b/g;
        switch (s) {
          case 1:
            g();
            break;
          default:
            h()
        }

        """
        #expect(b.text == expected, "\n\(b.text)")
        // The beautified text parses to the same shape.
        #expect(JSParser.parse(b.text).errors.isEmpty)
    }

    @Test func offsetMap() {
        let src = "a(b,c);d.e=f"
        let b = JSBeautifier.beautify(src)
        let orig = Array(src.utf8)
        let new = Array(b.text.utf8)
        for name in ["b", "c", "d", "e", "f"] {
            let o = orig.firstIndex(of: name.utf8.first!)!
            let n = b.newOffset(forOriginal: o)
            #expect(new[n] == name.utf8.first!)
            #expect(b.originalOffset(forNew: n) == o)
        }
    }

    @Test func preservesASINewlines() {
        let b = JSBeautifier.beautify("a=1\nb=2\nx\n++y")
        #expect(JSParser.parse(b.text).program.list.count == 4)
    }

    @Test func comments() {
        let b = JSBeautifier.beautify("/* head */a();// tail\nb()")
        #expect(b.text.contains("/* head */") && b.text.contains("// tail\n"))
    }
}
