// Package charts renders 24-hour CPU & RAM telemetry line charts to PNG in pure Go (zero CGO/matplotlib).
package charts

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

var (
	colBG     = color.RGBA{250, 251, 253, 255}
	colPlotBG = color.RGBA{255, 255, 255, 255}
	colBorder = color.RGBA{205, 212, 222, 255}
	colGrid   = color.RGBA{228, 233, 240, 255}
	colText   = color.RGBA{55, 65, 81, 255}
	colCPU    = color.RGBA{255, 87, 34, 255}  // #ff5722
	colRAM    = color.RGBA{33, 150, 243, 255} // #2196f3
)

// Minimal 5x7 ASCII bitmap glyphs for digits, '%', ':', '-', '.', 'A'-'Z', ' '
var glyphs5x7 = map[byte][7]uint8{
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3': {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'%': {0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03},
	':': {0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00},
	'-': {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'.': {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C},
	'(': {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')': {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	' ': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
}

func drawText(img *image.RGBA, x, y, scale int, s string, c color.RGBA) {
	cx := x
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' {
			ch -= 32
		}
		g, ok := glyphs5x7[ch]
		if !ok {
			cx += 6 * scale
			continue
		}
		for row := 0; row < 7; row++ {
			bits := g[row]
			for col := 0; col < 5; col++ {
				if (bits>>(4-col))&1 == 1 {
					for dy := 0; dy < scale; dy++ {
						for dx := 0; dx < scale; dx++ {
							px, py := cx+col*scale+dx, y+row*scale+dy
							if image.Pt(px, py).In(img.Bounds()) {
								img.SetRGBA(px, py, c)
							}
						}
					}
				}
			}
		}
		cx += 6 * scale
	}
}

func drawLine(img *image.RGBA, x0, y0, x1, y1, thickness int, c color.RGBA) {
	dx := math.Abs(float64(x1 - x0))
	dy := math.Abs(float64(y1 - y0))
	steps := int(math.Max(dx, dy))
	if steps == 0 {
		steps = 1
	}
	for i := 0; i <= steps; i++ {
		t := float64(i) / float64(steps)
		px := int(math.Round(float64(x0) + t*float64(x1-x0)))
		py := int(math.Round(float64(y0) + t*float64(y1-y0)))
		for oy := -thickness / 2; oy <= thickness/2; oy++ {
			for ox := -thickness / 2; ox <= thickness/2; ox++ {
				if image.Pt(px+ox, py+oy).In(img.Bounds()) {
					img.SetRGBA(px+ox, py+oy, c)
				}
			}
		}
	}
}

func drawDot(img *image.RGBA, cx, cy, r int, c color.RGBA) {
	for dy := -r; dy <= r; dy++ {
		for dx := -r; dx <= r; dx++ {
			if dx*dx+dy*dy <= r*r && image.Pt(cx+dx, cy+dy).In(img.Bounds()) {
				img.SetRGBA(cx+dx, cy+dy, c)
			}
		}
	}
}

// RenderLoadChartPNG renders a 960x480 24h CPU & RAM chart from server_stats rows.
func RenderLoadChartPNG(rows []db.ServerStat) ([]byte, error) {
	if len(rows) < 2 {
		return nil, nil
	}
	const (
		W      = 960
		H      = 480
		left   = 72
		right  = W - 32
		top    = 56
		bottom = H - 56
	)
	img := image.NewRGBA(image.Rect(0, 0, W, H))
	draw.Draw(img, img.Bounds(), &image.Uniform{colBG}, image.Point{}, draw.Src)
	plotRect := image.Rect(left, top, right, bottom)
	draw.Draw(img, plotRect, &image.Uniform{colPlotBG}, image.Point{}, draw.Src)

	// Grid lines & Y-axis labels (0%..100%)
	for pct := 0; pct <= 100; pct += 25 {
		y := bottom - int(float64(pct)/105.0*float64(bottom-top))
		for x := left; x <= right; x += 8 {
			drawLine(img, x, y, minInt(x+4, right), y, 1, colGrid)
		}
		lbl := fmt.Sprintf("%3d%%", pct)
		drawText(img, left-54, y-7, 2, lbl, colText)
	}

	// Plot border
	drawLine(img, left, top, right, top, 1, colBorder)
	drawLine(img, left, bottom, right, bottom, 1, colBorder)
	drawLine(img, left, top, left, bottom, 1, colBorder)
	drawLine(img, right, top, right, bottom, 1, colBorder)

	// Title & Legend
	drawText(img, left, 18, 2, "24H CPU / RAM (%)", colText)
	drawLine(img, right-220, 25, right-195, 25, 3, colCPU)
	drawText(img, right-188, 18, 2, "CPU (%)", colCPU)
	drawLine(img, right-100, 25, right-75, 25, 3, colRAM)
	drawText(img, right-68, 18, 2, "RAM (%)", colRAM)

	minTS := rows[0].Timestamp
	maxTS := rows[len(rows)-1].Timestamp
	spanTS := maxTS - minTS
	if spanTS <= 0 {
		spanTS = 1
	}

	xOf := func(ts int64) int {
		return left + int(float64(ts-minTS)/float64(spanTS)*float64(right-left))
	}
	yOf := func(pct float64) int {
		if pct < 0 {
			pct = 0
		}
		if pct > 105 {
			pct = 105
		}
		return bottom - int(pct/105.0*float64(bottom-top))
	}

	for i := 1; i < len(rows); i++ {
		x0, x1 := xOf(rows[i-1].Timestamp), xOf(rows[i].Timestamp)
		drawLine(img, x0, yOf(rows[i-1].CPU), x1, yOf(rows[i].CPU), 2, colCPU)
		drawLine(img, x0, yOf(rows[i-1].RAM), x1, yOf(rows[i].RAM), 2, colRAM)
	}
	step := maxInt(1, len(rows)/40)
	for i := 0; i < len(rows); i += step {
		px := xOf(rows[i].Timestamp)
		drawDot(img, px, yOf(rows[i].CPU), 3, colCPU)
		drawDot(img, px, yOf(rows[i].RAM), 3, colRAM)
	}

	// X-axis HH:MM ticks
	ticks := 5
	for i := 0; i <= ticks; i++ {
		ts := minTS + (spanTS*int64(i))/int64(ticks)
		px := xOf(ts)
		drawLine(img, px, bottom, px, bottom+5, 1, colBorder)
		tm := time.Unix(ts, 0).Format("15:04")
		drawText(img, px-28, bottom+14, 2, tm, colText)
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
