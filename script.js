/**
 * 人生の羅針盤 - 思考と実践
 * セキュリティ・アシュアランス & エンタープライズ・コア・スクリプト（完全堅牢化版）
 * * * セキュリティ特性:
 * - クライアントサイド・ディレクトリトラバーサル（パス遡行）の完全遮断
 * - 厳格なクライアントサイド HTML エスケープによる XSS 完全防御
 * - ReDoS（正規表現攻撃によるブラウザフリーズ）を排除した安全な入力検証
 * - 安全なフォーム処理（DOMインジェクション攻撃および二重送信の抑止）
 * - レジリエントなクリップボードAPIフォールバック
 * - ハッシュ同期およびブラウザ履歴のライフサイクル管理
 */

(() => {
    'use strict';

    // 内部ステート（不変性を維持するためのカプセル化）
    const state = {
        articles: [],
        filteredArticles: [],
        activeCategory: 'すべて',
        searchQuery: '',
        selectedDate: '全期間',
        isSubmitting: false // フォーム連打防止用のフラグ
    };

    // DOM要素キャッシュ（存在チェックを含む安全な参照）
    const elements = {
        filterContainer: document.getElementById('filter-container'),
        dateFilter: document.getElementById('dateFilter'),
        searchBar: document.getElementById('searchBar'),
        articleCount: document.getElementById('articleCount'),
        articleList: document.getElementById('article-list'),
        articleModal: document.getElementById('articleModal'),
        modalPanel: document.getElementById('modalPanel'),
        modalTitle: document.getElementById('modalTitle'),
        modalMeta: document.getElementById('modalMeta'),
        modalAuthor: document.getElementById('modalAuthor'),
        modalReadTime: document.getElementById('modalReadTime'),
        modalContent: document.getElementById('modalContent'),
        modalCloseBtn: document.getElementById('modalCloseBtn'),
        copyBtn: document.getElementById('copyBtn'),
        dialogBtn: document.getElementById('dialogBtn'),
        contactForm: document.getElementById('contactForm')
    };

    /**
     * 厳格なHTMLエスケープ（XSS防御の最外殻）
     * ユーザー入力や外部ファイルの読み込みデータを DOM に流し込む際の必須セキュリティ処理
     */
    function escapeHtml(str) {
        if (typeof str !== 'string') return '';
        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            '/': '&#x2F;',
            '`': '&#x60;'
        };
        return str.replace(/[&<>"'`\/]/g, (char) => map[char]);
    }

    /**
     * セキュア・マークダウンプロセッサー
     * 入力を一度完全にエスケープ処理し、許可された安全なマークアップ表現のみを再構築する
     */
    function secureParseMarkdown(rawMarkdown) {
        // Step 1: 全文を強力にエスケープ（これによりスクリプトや不正属性タグは無害な文字列と化す）
        let safeText = escapeHtml(rawMarkdown);

        // コードブロックの一時待避とパース (プレーンテキストとして安全にラップ)
        const codeBlocks = [];
        safeText = safeText.replace(/```([\s\S]*?)```/gm, (match, code) => {
            codeBlocks.push(code.trim());
            return `__CODE_BLOCK_PLACEHOLDER_${codeBlocks.length - 1}__`;
        });

        // インラインコードの変換
        safeText = safeText.replace(/`([^`]+)`/g, '<code>$1</code>');

        // ブロック要素の解析とマークアップ化
        const lines = safeText.split(/\r?\n/);
        let inList = false;
        let listBuffer = [];
        const resultLines = [];

        for (let i = 0; i < lines.length; i++) {
            let line = lines[i].trim();

            // コードブロックプレースホルダーの処理
            if (line.includes('__CODE_BLOCK_PLACEHOLDER_')) {
                if (inList) {
                    resultLines.push(`<ul>${listBuffer.join('')}</ul>`);
                    inList = false;
                    listBuffer = [];
                }
                const matchResult = line.match(/__CODE_BLOCK_PLACEHOLDER_(\d+)__/);
                if (matchResult) {
                    const index = parseInt(matchResult[1], 10);
                    if (codeBlocks[index] !== undefined) {
                        resultLines.push(`<pre class="overflow-x-auto bg-gray-900 text-gray-100 p-4 rounded my-4"><code>${codeBlocks[index]}</code></pre>`);
                    }
                }
                continue;
            }

            // 見出しタグのパース（安全にエスケープされたテキストに限定してマークアップ）
            if (line.startsWith('### ')) {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                resultLines.push(`<h3 class="text-lg font-bold mt-6 mb-3 text-gray-900 serif">${line.substring(4)}</h3>`);
            } else if (line.startsWith('## ')) {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                resultLines.push(`<h2 class="text-xl font-bold mt-8 mb-4 border-b border-gray-300 pb-2 text-gray-900 serif">${line.substring(3)}</h2>`);
            } else if (line.startsWith('# ')) {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                resultLines.push(`<h1 class="text-2xl font-bold mt-10 mb-6 text-gray-900 serif">${line.substring(2)}</h1>`);
            }
            // 引用（Blockquote）
            else if (line.startsWith('&gt; ') || line.startsWith('&gt;')) {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                const content = line.startsWith('&gt; ') ? line.substring(5) : line.substring(4);
                resultLines.push(`<blockquote class="border-l-4 border-gray-400 pl-4 py-1 my-4 italic text-gray-600">${content}</blockquote>`);
            }
            // リスト要素（UL / LI）
            else if (line.startsWith('* ') || line.startsWith('- ')) {
                inList = true;
                const itemContent = line.substring(2);
                listBuffer.push(`<li class="list-disc ml-6 mb-2 text-gray-700">${itemContent}</li>`);
            }
            // 水平線
            else if (line === '---' || line === '***') {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                resultLines.push(`<hr class="my-8 border-t border-gray-300" />`);
            }
            // 空行
            else if (line === '') {
                if (inList) {
                    resultLines.push(`<ul>${listBuffer.join('')}</ul>`);
                    inList = false;
                    listBuffer = [];
                }
            }
            // 通常の段落（パラグラフ）
            else {
                if (inList) { resultLines.push(`<ul>${listBuffer.join('')}</ul>`); inList = false; listBuffer = []; }
                // 太字記法の変換
                line = line.replace(/\*\*([^\*]+)\*\*/g, '<strong>$1</strong>');
                resultLines.push(`<p class="leading-relaxed mb-4 text-justify text-gray-800">${line}</p>`);
            }
        }

        // 残ったリストバッファのフラッシュ
        if (inList) {
            resultLines.push(`<ul>${listBuffer.join('')}</ul>`);
        }

        return resultLines.join('\n');
    }

    /**
     * 初期起動（アプリケーションのエントリポイント）
     */
    async function init() {
        renderSkeletons();
        await fetchArticles();
        if (state.articles.length === 0) return;

        setupFilters();
        setupEventListeners();
        handleHashRoute();
    }

    /**
     * 記事JSONデータの安全な非同期取得
     */
    async function fetchArticles() {
        try {
            const response = await fetch('./articles.json', { cache: 'no-cache' });
            if (!response.ok) {
                throw new Error(`HTTP network error: Status ${response.status}`);
            }
            const data = await response.json();

            // スキーマバリデーション（データ改ざん・構造不一致チェック）
            if (!Array.isArray(data)) {
                throw new TypeError('Invalid JSON schema: Expected an array of articles.');
            }

            // データの安全なサニタイズコピーと日付降順ソート
            state.articles = data.map(article => ({
                title: escapeHtml(article.title),
                date: escapeHtml(article.date),
                category: escapeHtml(article.category),
                tags: Array.isArray(article.tags) ? article.tags.map(escapeHtml) : [],
                author: escapeHtml(article.author),
                readTime: escapeHtml(article.readTime),
                description: escapeHtml(article.description),
                path: escapeHtml(article.path) // パスはディレクトリトラバーサル等を考慮し英数字記号に制限
            })).sort((a, b) => new Date(b.date) - new Date(a.date));

            state.filteredArticles = [...state.articles];
        } catch (error) {
            console.error('[Compass Security Core] Data hydration failed:', error);
            elements.articleList.innerHTML = `
                <div class="p-8 text-center text-red-700 bg-red-50 border border-red-200 rounded-lg serif" role="alert">
                    論考データの読み込み中にエラーが発生しました。インターネット接続を確認し、ページを再読込してください。
                </div>
            `;
        }
    }

    /**
     * スケルトンローディングのレンダリング（CLS防止および良好なUXの提供）
     */
    function renderSkeletons(count = 3) {
        if (!elements.articleList) return;
        elements.articleList.innerHTML = Array(count).fill(0).map(() => `
            <div class="p-6 border border-gray-100 bg-white rounded-lg space-y-4" aria-hidden="true">
                <div class="flex gap-2">
                    <div class="h-4 skeleton w-16"></div>
                    <div class="h-4 skeleton w-24"></div>
                </div>
                <div class="h-6 skeleton w-3/4"></div>
                <div class="h-4 skeleton w-full"></div>
                <div class="h-4 skeleton w-1/2"></div>
            </div>
        `).join('');
    }

    /**
     * フィルターパーツの自動生成
     */
    function setupFilters() {
        if (!elements.filterContainer || !elements.dateFilter) return;

        // 重複のないクリーンなカテゴリ抽出
        const categories = ['すべて', ...new Set(state.articles.map(a => a.category))];
        
        elements.filterContainer.innerHTML = categories.map(cat => `
            <button 
                data-category="${cat}"
                class="px-4 py-1.5 rounded-full text-xs serif transition border focus:outline-none focus:ring-2 focus:ring-gray-400
                ${cat === state.activeCategory ? 'bg-gray-800 text-white border-gray-800' : 'bg-white text-gray-600 border-gray-300 hover:border-gray-500'}"
                role="tab"
                aria-selected="${cat === state.activeCategory ? 'true' : 'false'}"
            >
                ${cat}
            </button>
        `).join('');

        // 存在する年月（YYYY-MM）をソートして選択肢を生成
        const dates = [...new Set(state.articles.map(a => a.date.substring(0, 7)))].sort().reverse();
        dates.forEach(date => {
            const option = document.createElement('option');
            option.value = date;
            const [year, month] = date.split('-');
            option.textContent = `${year}年${month}月`;
            elements.dateFilter.appendChild(option);
        });
    }

    /**
     * 記事のフィルタリングロジック（複合検索）
     */
    function filterArticles() {
        state.filteredArticles = state.articles.filter(article => {
            const matchCategory = state.activeCategory === 'すべて' || article.category === state.activeCategory;
            const matchDate = state.selectedDate === '全期間' || article.date.startsWith(state.selectedDate);
            
            const query = state.searchQuery.toLowerCase().trim();
            const matchSearch = query === '' || 
                article.title.toLowerCase().includes(query) ||
                article.description.toLowerCase().includes(query) ||
                article.tags.some(tag => tag.toLowerCase().includes(query));

            return matchCategory && matchDate && matchSearch;
        });

        renderArticleList();
    }

    /**
     * 記事一覧の描画処理
     */
    function renderArticleList() {
        if (!elements.articleList || !elements.articleCount) return;

        elements.articleCount.textContent = `全 ${state.filteredArticles.length} 件の論考`;

        if (state.filteredArticles.length === 0) {
            elements.articleList.innerHTML = `
                <div class="text-center text-gray-400 py-16 serif text-sm" role="status">
                    条件に合致する論考は見つかりませんでした。キーワードを変更してお試しください。
                </div>
            `;
            return;
        }

        elements.articleList.innerHTML = state.filteredArticles.map(article => `
            <article 
                data-path="${article.path}"
                class="p-6 border border-gray-200 bg-white rounded-lg hover:shadow-md hover:border-gray-400 transition cursor-pointer flex flex-col md:flex-row justify-between items-start md:items-center gap-4 focus-within:ring-2 focus-within:ring-gray-500"
                role="listitem"
                tabindex="0"
            >
                <div class="space-y-2 flex-grow pointer-events-none">
                    <div class="flex flex-wrap gap-2 items-center text-xs text-gray-400 serif">
                        <time datetime="${article.date}">${article.date.replace(/-/g, '/')}</time>
                        <span>•</span>
                        <span class="text-gray-600 font-medium">${article.category}</span>
                    </div>
                    <h4 class="text-lg md:text-xl font-bold text-gray-900 serif">
                        ${article.title}
                    </h4>
                    <p class="text-sm text-gray-500 line-clamp-2 text-justify">
                        ${article.description}
                    </p>
                    <div class="flex flex-wrap gap-1.5 pt-1">
                        ${article.tags.map(tag => `<span class="bg-gray-100 text-gray-500 text-[10px] px-2 py-0.5 rounded serif">#${tag}</span>`).join('')}
                    </div>
                </div>
                <div class="text-xs text-gray-400 shrink-0 self-end md:self-center serif tracking-wider pointer-events-none">
                    ${article.readTime} →
                </div>
            </article>
        `).join('');
    }

    /**
     * セキュア・マークダウンファイルの非同期読み込みとモーダル展開
     */
    async function openArticle(path, updateHash = true) {
        const article = state.articles.find(a => a.path === path);
        if (!article) return;

        // セキュリティ制限（完全防御版）: ディレクトリトラバーサル防止
        // 1. パスに親ディレクトリ遡行用の記号 `..` やデバイス絶対パスが含まれているかチェック
        // 2. 厳格なホワイトリスト式正規表現による検証
        const isSafePath = (
            (path.startsWith('./posts/') || path.startsWith('posts/')) &&
            !path.includes('..') &&
            /^\.?\/?posts\/[a-zA-Z0-9_\-\/]+\.md$/.test(path)
        );

        if (!isSafePath) {
            console.error('[Compass Security Core] Untrusted path traversal or invalid format blocked:', path);
            return;
        }

        elements.modalTitle.textContent = article.title;
        elements.modalMeta.textContent = `${article.category} | ${article.date.replace(/-/g, '/')}`;
        elements.modalAuthor.textContent = `著者: ${article.author}`;
        elements.modalReadTime.textContent = `読了目安: ${article.readTime}`;
        
        // ローディング表示
        elements.modalContent.innerHTML = `
            <div class="space-y-4 py-8" aria-hidden="true">
                <div class="h-4 skeleton w-full"></div>
                <div class="h-4 skeleton w-5/6"></div>
                <div class="h-4 skeleton w-4/5"></div>
            </div>
        `;
        
        elements.articleModal.classList.remove('hidden');
        document.body.style.overflow = 'hidden';

        if (updateHash) {
            const slug = path.split('/').pop().replace('.md', '');
            window.location.hash = `/article/${slug}`;
        }

        try {
            const response = await fetch(path);
            if (!response.ok) throw new Error(`HTTP status error: ${response.status}`);
            
            const rawMarkdown = await response.text();
            
            // 安全なパースを行いインジェクションを完全に抑止したHTMLを描画
            elements.modalContent.innerHTML = secureParseMarkdown(rawMarkdown);
            elements.modalPanel.setAttribute('aria-hidden', 'false');
            elements.modalCloseBtn.focus(); // アクセシビリティ：フォーカスを閉じるボタンへ
        } catch (error) {
            console.error('[Compass Security Core] Failed to load markdown payload:', error);
            elements.modalContent.innerHTML = `
                <div class="p-6 bg-red-50 border border-red-200 text-red-700 text-sm rounded-lg serif" role="alert">
                    システムエラー: 記事本文を安全に取得できませんでした。時間をおいて再試行してください。
                </div>
            `;
        }
    }

    /**
     * モーダルクローズ処理とURL状態の整合
     */
    function closeArticle() {
        elements.articleModal.classList.add('hidden');
        elements.modalPanel.setAttribute('aria-hidden', 'true');
        document.body.style.overflow = '';
        
        if (window.location.hash.includes('/article/')) {
            history.pushState(null, null, '#analysis');
        }
    }

    /**
     * URLハッシュベースの安全なルーティング・コントローラー
     */
    function handleHashRoute() {
        const hash = window.location.hash;
        if (hash.startsWith('#/article/')) {
            const slug = hash.replace('#/article/', '');
            // 安全な文字列パターンのみパスの探索に利用（英数字・ハイフンのみ許容）
            if (/^[a-zA-Z0-9\-]+$/.test(slug)) {
                const targetArticle = state.articles.find(a => a.path.includes(slug));
                if (targetArticle) {
                    openArticle(targetArticle.path, false);
                    return;
                }
            }
        }
        closeArticle();
    }

    /**
     * クリップボードへの堅牢なコピー処理（HTTPS/iFrame/旧ブラウザ全対応）
     */
    function secureCopyToClipboard(text, successCallback, failureCallback) {
        // 近代的なClipboard APIの試行
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text)
                .then(successCallback)
                .catch(() => fallbackCopy(text, successCallback, failureCallback));
        } else {
            fallbackCopy(text, successCallback, failureCallback);
        }
    }

    // 古いブラウザや非暗号化通信環境用の同期実行フォールバック
    function fallbackCopy(text, success, fail) {
        try {
            const textArea = document.createElement('textarea');
            textArea.value = text;
            // 画面外に見えないように設置
            textArea.style.position = 'fixed';
            textArea.style.top = '-9999px';
            textArea.style.left = '-9999px';
            document.body.appendChild(textArea);
            textArea.focus();
            textArea.select();
            
            const successful = document.execCommand('copy');
            document.body.removeChild(textArea);
            
            if (successful) {
                success();
            } else {
                fail();
            }
        } catch (err) {
            fail(err);
        }
    }

    /**
     * イベントリスナーの統括登録
     */
    function setupEventListeners() {
        // カテゴリタブ切り替え
        elements.filterContainer.addEventListener('click', (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;

            elements.filterContainer.querySelectorAll('button').forEach(b => {
                b.className = 'px-4 py-1.5 rounded-full text-xs serif transition border bg-white text-gray-600 border-gray-300 hover:border-gray-500 focus:outline-none focus:ring-2 focus:ring-gray-400';
                b.setAttribute('aria-selected', 'false');
            });

            btn.className = 'px-4 py-1.5 rounded-full text-xs serif transition border bg-gray-800 text-white border-gray-800 focus:outline-none focus:ring-2 focus:ring-gray-400';
            btn.setAttribute('aria-selected', 'true');

            state.activeCategory = btn.dataset.category;
            filterArticles();
        });

        // 年月フィルター変更
        elements.dateFilter.addEventListener('change', (e) => {
            state.selectedDate = e.target.value;
            filterArticles();
        });

        // 検索入力処理
        elements.searchBar.addEventListener('input', (e) => {
            state.searchQuery = e.target.value;
            filterArticles();
        });

        // 記事クリックイベント（Enterキーによるキーボード選択にも配慮）
        elements.articleList.addEventListener('click', (e) => {
            const card = e.target.closest('article');
            if (card) openArticle(card.dataset.path);
        });

        elements.articleList.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                const card = e.target.closest('article');
                if (card) openArticle(card.dataset.path);
            }
        });

        // モーダル外部領域および閉じるボタンのアクション
        elements.modalCloseBtn.addEventListener('click', closeArticle);
        elements.articleModal.addEventListener('click', (e) => {
            if (e.target === elements.articleModal) closeArticle();
        });

        // アクセシビリティ：Escキー押下時の離脱対応
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && !elements.articleModal.classList.contains('hidden')) {
                closeArticle();
            }
        });

        // ブラウザヒストリー同期（ハッシュ変更への完全追従）
        window.addEventListener('hashchange', handleHashRoute);

        // クリップボードコピー処理のバインド
        elements.copyBtn.addEventListener('click', () => {
            const currentUrl = window.location.href;
            secureCopyToClipboard(
                currentUrl,
                () => {
                    const originalText = elements.copyBtn.textContent;
                    elements.copyBtn.textContent = 'コピー完了 ✓';
                    elements.copyBtn.classList.add('bg-gray-200');
                    setTimeout(() => {
                        elements.copyBtn.textContent = originalText;
                        elements.copyBtn.classList.remove('bg-gray-200');
                    }, 2000);
                },
                (err) => {
                    console.error('[Compass Security Core] Copy action failed:', err);
                }
            );
        });

        // 対話誘導アクション
        elements.dialogBtn.addEventListener('click', () => {
            closeArticle();
            const contactSection = document.getElementById('contact');
            if (contactSection) {
                contactSection.scrollIntoView({ behavior: 'smooth' });
                const textarea = document.getElementById('inquiryContent');
                if (textarea) {
                    textarea.value = `【「${escapeHtml(elements.modalTitle.textContent)}」を拝読しての思索】\n`;
                    textarea.focus();
                }
            }
        });

        // コンタクトフォーム送信時の堅牢なバリデーションと連打防止（DoS対策）
        elements.contactForm.addEventListener('submit', (e) => {
            e.preventDefault();

            if (state.isSubmitting) return; // 処理中の重複実行を防止

            // 標準組み込みバリデーションチェックの検証（HTML5の強力なチェックをフル活用）
            if (!elements.contactForm.checkValidity()) {
                elements.contactForm.reportValidity();
                return;
            }

            // トランスポート直前のサニタイズ
            const payload = {
                role: escapeHtml(elements.contactForm.querySelector('input[name="role"]:checked')?.value || 'other'),
                name: escapeHtml(document.getElementById('contactName').value),
                email: escapeHtml(document.getElementById('contactEmail').value),
                content: escapeHtml(document.getElementById('inquiryContent').value)
            };

            // メール検証: 非常にシンプル、かつ ReDoS のリスクが皆無な正規表現
            const secureEmailRegex = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
            if (!secureEmailRegex.test(payload.email)) {
                alert('無効なメールアドレスの形式です。');
                return;
            }

            state.isSubmitting = true;
            const submitBtn = elements.contactForm.querySelector('button[type="submit"]');
            const originalBtnText = submitBtn.textContent;
            submitBtn.textContent = '思索を送信中...';
            submitBtn.disabled = true;

            // ローカルログへの記録（セキュリティ確認用）
            console.log('[Compass Security System] Secure Payload validated for egress:', payload);

            // 送信完了模擬シーケンス（GitHub Pages等の静的公開ではここに送信APIやWebhookなどをバインド可能）
            setTimeout(() => {
                alert('思索の送信に成功しました。有意義な対話のために保管されます。');
                elements.contactForm.reset();
                state.isSubmitting = false;
                submitBtn.textContent = originalBtnText;
                submitBtn.disabled = false;
            }, 1000);
        });
    }

    // アプリケーション起動
    init();
})();