# usage: q.sh "query" -> appends to queries.log
r=$(gh api -X GET search/code -f q="$1" -f per_page=40 --jq '"TOTAL=\(.total_count)\n" + ([.items[] | "\(.repository.full_name)  \(.path)"] | join("\n"))' 2>&1)
echo "### $1" | tee -a queries.log
echo "$r" | tee -a queries.log
echo >> queries.log
